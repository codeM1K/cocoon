"""Governance plane facade and HTTP API (RIB-ICD-006 §6; GOV-6, GOV-7, GOV-10).

The plane is never on the path of routine ribosome work (CON-04): ribosomes keep operating on
cached, signed objects when it is unreachable.
"""

from __future__ import annotations

import hashlib
import json
import ssl
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from ribosome.clock import DAY, Clock, system_clock
from ribosome.crypto import SigningKey, constant_time_equal, random_id
from ribosome.errors import PolicyError, RibosomeError, VerificationError
from ribosome.governance.authority import CertificateAuthority, anchor_fingerprint
from ribosome.governance.ledger import TrustLedger
from ribosome.governance.repository import Repository
from ribosome.governance.store import GovStore
from ribosome.schemas.common import TIER_RANK, PublicKey, SignedObject, tier_min
from ribosome.schemas.facts import AuditAnchor, Fact, LedgerEvent, UsageContribution
from ribosome.schemas.governance import (
    Bounds,
    Certificate,
    Genome,
    GovRequest,
    Seed,
    TrustAnchor,
    Who,
)
from ribosome.signing import Verifier, parse_body, verify_threshold

MAX_BODY = 4 * 1024 * 1024
REQUEST_SKEW_S = 300
TOKEN_LIFETIME_S = DAY
RENEW_GRACE_S = 30 * DAY


class GovernancePlane:
    def __init__(
        self,
        store: GovStore,
        anchor: TrustAnchor,
        ca_key: SigningKey,
        ledger_key: SigningKey,
        operator_token: str,
        clock: Clock = system_clock,
    ) -> None:
        if len(operator_token) < 32:
            raise ValueError("operator token must be at least 32 characters")
        self.store = store
        self.anchor = anchor
        self.verifier = Verifier(anchor)
        self.clock = clock
        self.ca = CertificateAuthority(ca_key, clock)
        self.ledger = TrustLedger(store, ledger_key, self.current_genome, clock)
        self.repo = Repository(store, self.current_genome, clock)
        self._operator_token = operator_token
        if store.get_json("revocations") is None:
            store.set_json("revocations", self.ca.issue_revocations(0, []).to_json())

    # signed governance objects --------------------------------------------------------

    def current_genome_obj(self) -> SignedObject | None:
        raw = self.store.get_json("genome")
        return SignedObject.parse(raw) if raw else None

    def current_genome(self) -> Genome | None:
        obj = self.current_genome_obj()
        if obj is None:
            return None
        try:
            return self.verifier.genome(obj, self.clock())
        except VerificationError:
            return None

    def publish_genome(self, obj: SignedObject) -> Genome:
        g = self.verifier.genome(obj, self.clock())
        held = self.current_genome_obj()
        if held is not None:
            old = self.verifier.genome_signatures(held)
            if g.version <= old.version:
                raise PolicyError("genome version must increase (GOV-6)")
        self.store.set_json("genome", obj.to_json())
        return g

    def revocations_obj(self) -> SignedObject:
        return SignedObject.parse(self.store.get_json("revocations"))

    def revoked(self) -> set[str]:
        return set(self.verifier.revocation_list(self.revocations_obj()).revoked_serials)

    def revoke(self, serials: list[str], ribosome_ids: list[str] | None = None) -> SignedObject:
        """Revocation is per ribosome: revoking any serial revokes its ribosome and every
        certificate ever issued to it, so an older, unrevoked certificate cannot be used to
        renew or to speak in the hive (GOV-7)."""
        targets = set(ribosome_ids or [])
        for s in serials:
            rows = self.store.query("SELECT ribosome_id FROM issued_certs WHERE serial = ?", (s,))
            targets.update(r[0] for r in rows)
        all_serials = set(serials)
        now = self.clock()
        with self.store.tx() as db:
            for cid in targets:
                db.execute("INSERT OR IGNORE INTO revoked_ribosomes (ribosome_id, at) "
                           "VALUES (?, ?)", (cid, now))
                all_serials.update(r[0] for r in db.execute(
                    "SELECT serial FROM issued_certs WHERE ribosome_id = ?", (cid,)).fetchall())
        rl = self.verifier.revocation_list(self.revocations_obj())
        obj = self.ca.issue_revocations(rl.seq + 1, sorted(set(rl.revoked_serials) | all_serials))
        self.store.set_json("revocations", obj.to_json())
        return obj

    def _record_cert(self, cert_obj: SignedObject) -> None:
        b = cert_obj.body
        with self.store.tx() as db:
            db.execute("INSERT INTO issued_certs (serial, ribosome_id, issued_at, expires_at) "
                       "VALUES (?, ?, ?, ?)", (b["serial"], b["ribosome_id"], b["issued_at"],
                                               b["expires_at"]))

    def _recent_serials(self, ribosome_id: str, n: int) -> list[str]:
        rows = self.store.query("SELECT serial FROM issued_certs WHERE ribosome_id = ? "
                                "ORDER BY rowid DESC LIMIT ?", (ribosome_id, n))
        return [str(r[0]) for r in rows]

    def ribosome_revoked(self, ribosome_id: str) -> bool:
        return bool(self.store.query("SELECT 1 FROM revoked_ribosomes WHERE ribosome_id = ?",
                                     (ribosome_id,)))

    def publish_order(self, obj: SignedObject) -> None:
        if obj.kind == "halt_order":
            order_id, issued = (o := self.verifier.halt(obj)).halt_id, o.issued_at
        elif obj.kind == "resume_order":
            order_id, issued = (r := self.verifier.resume(obj)).resume_id, r.issued_at
        else:
            raise VerificationError("not an order")
        with self.store.tx() as db:
            db.execute("INSERT OR IGNORE INTO orders (order_id, kind, obj, issued_at) "
                       "VALUES (?, ?, ?, ?)", (order_id, obj.kind, json.dumps(obj.to_json()),
                                               issued))

    def orders(self) -> list[dict[str, Any]]:
        rows = self.store.query("SELECT obj FROM orders ORDER BY issued_at")
        return [json.loads(r[0]) for r in rows]

    # enrolment (GOV-9, GOV-10, REP-4) ---------------------------------------------------

    def enrol_token(self, params: dict[str, Any]) -> str:
        required = {"host_id", "host_kind", "role", "principal_id", "principal_name",
                    "principal_kind"}
        missing = required - params.keys()
        if missing:
            raise PolicyError(f"missing enrolment parameters: {sorted(missing)}")
        token = random_id(32)
        with self.store.tx() as db:
            db.execute("INSERT INTO enrol_tokens (token_hash, params, expires_at) VALUES (?, ?, ?)",
                       (hashlib.sha256(token.encode()).hexdigest(), json.dumps(params),
                        self.clock() + TOKEN_LIFETIME_S))
        return token

    def enrol(self, token: str, host_id: str, sign_key: PublicKey, kx_key: PublicKey,
              principal_key: PublicKey) -> dict[str, Any]:
        g = self.current_genome()
        if g is None:
            raise PolicyError("no valid genome; enrolment closed")
        th = hashlib.sha256(token.encode()).hexdigest()
        now = self.clock()
        with self.store.tx() as db:
            row = db.execute("SELECT params, expires_at, used_at FROM enrol_tokens "
                             "WHERE token_hash = ?", (th,)).fetchone()
            if row is None or row[2] is not None or row[1] <= now:
                raise VerificationError("enrolment token unknown, used or expired (GOV-10)")
            db.execute("UPDATE enrol_tokens SET used_at = ? WHERE token_hash = ?", (now, th))
        p = json.loads(row[0])
        if p["host_id"] != host_id:
            raise VerificationError("token was issued for another host")
        if sign_key.alg != "Ed25519" or principal_key.alg != "Ed25519" or kx_key.alg != "X25519":
            raise VerificationError("wrong key algorithms")
        cert_obj = self.ca.issue_certificate(
            host_id=host_id, host_kind=p["host_kind"], role=p["role"],
            principal_id=p["principal_id"], sign_key=sign_key, kx_key=kx_key,
            lifetime_s=g.max_cert_lifetime_s, clearance=p.get("clearance"),
            serves_inference=bool(p.get("serves_inference", False)),
        )
        ribosome_id = "r-" + sign_key.kid
        what, why, missions = self.repo.seed_parts(host_id, p["role"])
        ceiling = g.sight_ceilings.get(p["host_kind"], "S0")
        sight_max = tier_min(p.get("sight_max", ceiling), ceiling)
        seed = Seed(
            ribosome_id=ribosome_id, host_id=host_id, host_kind=p["host_kind"], issued_at=now,
            what=what,
            who=Who(principal_id=p["principal_id"], principal_name=p["principal_name"],
                    principal_kind=p["principal_kind"], role=p["role"],
                    principal_key=principal_key),
            why=why,
            bounds=Bounds(sight_max=sight_max, managed_dirs=list(p.get("managed_dirs", [])),
                          memory_limit_mb=int(p.get("memory_limit_mb", 512)),
                          cpu_backoff_percent=int(p.get("cpu_backoff_percent", 85))),
            missions=missions,
        )
        seed_obj = self.ca.issue_seed(seed)
        if self.ribosome_revoked(ribosome_id):
            raise VerificationError("this key belongs to a revoked ribosome")
        self._record_cert(cert_obj)
        with self.store.tx() as db:
            db.execute(
                "INSERT OR REPLACE INTO ribosomes (ribosome_id, host_id, host_kind, role,"
                " principal_id, principal_key, cert, seed, enrolled_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (ribosome_id, host_id, p["host_kind"], p["role"], p["principal_id"],
                 principal_key.model_dump_json(), json.dumps(cert_obj.to_json()),
                 json.dumps(seed_obj.to_json()), now))
        return {"certificate": cert_obj.to_json(), "seed": seed_obj.to_json()}

    # ribosome requests ------------------------------------------------------------------

    def _renewal_only(self, obj: SignedObject, now: int) -> tuple[dict[str, Any], Certificate]:
        """An expired certificate may still be used for ``renew`` — and nothing else — within
        RENEW_GRACE_S, if it is not revoked and is the latest certificate issued to the ribosome."""
        if obj.cert is None:
            raise VerificationError("no certificate")
        cert = parse_body(Certificate, verify_threshold(obj.cert, "certificate",
                                                        self.anchor.ca_keys, 1))
        if not (cert.expires_at <= now < cert.expires_at + RENEW_GRACE_S):
            raise VerificationError("certificate is outside its validity window")
        if cert.serial in self.revoked():
            raise VerificationError("certificate is revoked")
        body = verify_threshold(obj, "gov_request", [cert.sign_key], 1)
        if body.get("op") != "renew":
            raise VerificationError("an expired certificate may only be used to renew")
        return body, cert

    def handle_request(self, obj: SignedObject) -> dict[str, Any]:
        g = self.current_genome()
        now = self.clock()
        try:
            body, cert = self.verifier.ribosome_signed(
                obj, "gov_request", now, self.revoked(),
                g.max_cert_lifetime_s if g else None)
        except VerificationError as exc:
            if "validity window" not in str(exc):
                raise
            body, cert = self._renewal_only(obj, now)
        req = parse_body(GovRequest, body)
        if abs(req.sent_at - now) > REQUEST_SKEW_S:
            raise VerificationError("request outside the time window")
        if not self.store.query("SELECT 1 FROM ribosomes WHERE ribosome_id = ?",
                                (cert.ribosome_id,)):
            raise VerificationError("unknown ribosome")
        if self.ribosome_revoked(cert.ribosome_id):
            raise VerificationError("ribosome is revoked")
        # Only the latest certificate speaks for a ribosome. Renewal also accepts the one before
        # it, so a ribosome that crashed before saving a renewed certificate is not locked out.
        allowed = self._recent_serials(cert.ribosome_id, 2 if req.op == "renew" else 1)
        if cert.serial not in allowed:
            raise VerificationError("only the latest certificate may be used")
        if not self.store.use_once("req:" + req.request_id, now):
            raise VerificationError("replayed request")
        handler: Callable[[Any, dict[str, Any]], dict[str, Any]] = getattr(self, "_op_" + req.op)
        return handler(cert, req.args)

    def _op_renew(self, cert: Any, args: dict[str, Any]) -> dict[str, Any]:
        g = self.current_genome()
        if g is None:
            raise PolicyError("no valid genome")
        new = self.ca.renew(cert, g.max_cert_lifetime_s)
        self._record_cert(new)
        with self.store.tx() as db:
            db.execute("UPDATE ribosomes SET cert = ? WHERE ribosome_id = ?",
                       (json.dumps(new.to_json()), cert.ribosome_id))
        return {"certificate": new.to_json()}

    def _op_publish_facts(self, cert: Any, args: dict[str, Any]) -> dict[str, Any]:
        g = self.current_genome()
        accepted, rejected = 0, []
        for raw in list(args.get("facts", []))[:5000]:
            try:
                body, fcert = self.verifier.ribosome_signed(
                    SignedObject.parse(raw), "fact", self.clock(), self.revoked(),
                    g.max_cert_lifetime_s if g else None)
                if fcert.ribosome_id != cert.ribosome_id:
                    raise VerificationError("fact signed by another ribosome")
                self.repo.publish_fact(parse_body(Fact, body), fcert)
                accepted += 1
            except RibosomeError as exc:
                rejected.append(str(exc))
        return {"accepted": accepted, "rejected": rejected}

    def _op_contribute_usage(self, cert: Any, args: dict[str, Any]) -> dict[str, Any]:
        items = [parse_body(UsageContribution, c) for c in list(args.get("contributions", []))]
        return {"stored": self.repo.contribute_usage(cert, items)}

    def _op_report_events(self, cert: Any, args: dict[str, Any]) -> dict[str, Any]:
        events = [parse_body(LedgerEvent, e) for e in list(args.get("events", []))[:10000]]
        return {"stored": self.ledger.record_events(cert.ribosome_id, events)}

    def _op_promote(self, cert: Any, args: dict[str, Any]) -> dict[str, Any]:
        grant = self.ledger.promote(cert.ribosome_id, SignedObject.parse(args.get("approval")),
                                    self.verifier)
        return {"grant": grant.to_json()}

    def _op_fetch_grants(self, cert: Any, args: dict[str, Any]) -> dict[str, Any]:
        return {"grants": [g.to_json() for g in self.ledger.grants(cert.ribosome_id)]}

    def _op_anchor_audit(self, cert: Any, args: dict[str, Any]) -> dict[str, Any]:
        a = parse_body(AuditAnchor, args)
        with self.store.tx() as db:
            db.execute("INSERT OR IGNORE INTO audit_anchors (ribosome_id, seq, head, at) "
                       "VALUES (?, ?, ?, ?)", (cert.ribosome_id, a.seq, a.head, self.clock()))
        return {"stored": True}

    def _op_catalog(self, cert: Any, args: dict[str, Any]) -> dict[str, Any]:
        return {"services": [c.dump() for c in self.repo.catalog()]}

    # operator -------------------------------------------------------------------------

    def check_operator(self, token: str) -> None:
        if not constant_time_equal(token, self._operator_token):
            raise VerificationError("operator authentication failed")

    def operator(self, op: str, args: dict[str, Any]) -> dict[str, Any]:
        if op == "enrol_token":
            return {"token": self.enrol_token(args)}
        if op == "publish_genome":
            g = self.publish_genome(SignedObject.parse(args.get("genome")))
            return {"version": g.version}
        if op == "publish_order":
            self.publish_order(SignedObject.parse(args.get("order")))
            return {"stored": True}
        if op == "revoke":
            serials = [str(s) for s in args.get("serials", [])]
            ribosome_ids = [str(c) for c in args.get("ribosome_ids", [])]
            return {"revocations": self.revoke(serials, ribosome_ids).to_json()}
        if op == "set_target":
            self.repo.set_target(dict(args.get("target", {})))
            return {"stored": True}
        if op == "baseline_xml":
            return {"xml": self.repo.baseline().to_xml()}
        if op == "gaps":
            return {"gaps": self.repo.gaps().__dict__}
        if op == "ledger":
            return {"ledger": self.ledger.report(str(args.get("ribosome_id", "")))}
        raise PolicyError(f"unknown operator op {op!r}")

    def anchor_info(self) -> dict[str, Any]:
        return {"anchor": self.anchor.dump(), "fingerprint": anchor_fingerprint(self.anchor)}


# --------------------------------------------------------------------------- HTTP binding


def _status_for(exc: Exception) -> int:
    if isinstance(exc, VerificationError):
        return 401
    if isinstance(exc, PolicyError):
        return 403
    return 400


def make_handler(plane: GovernancePlane) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "ribosome-governance/0.1"
        timeout = 30  # a client that connects and sends nothing does not hold a thread

        def log_message(self, format: str, *args: Any) -> None:
            return  # requests are audited by function, not by access log

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> Any:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or n > MAX_BODY:
                raise VerificationError("missing or oversized body")
            return json.loads(self.rfile.read(n))

        def do_GET(self) -> None:
            try:
                if self.path == "/v1/anchor":
                    self._send(200, plane.anchor_info())
                elif self.path == "/v1/genome":
                    obj = plane.current_genome_obj()
                    self._send(200, {"genome": obj.to_json() if obj else None})
                elif self.path == "/v1/revocations":
                    self._send(200, {"revocations": plane.revocations_obj().to_json()})
                elif self.path == "/v1/orders":
                    self._send(200, {"orders": plane.orders()})
                else:
                    self._send(404, {"error": "not_found", "detail": self.path})
            except (RibosomeError, ValueError) as exc:
                self._send(_status_for(exc), {"error": type(exc).__name__, "detail": str(exc)})

        def do_POST(self) -> None:
            try:
                body = self._body()
                if not isinstance(body, dict):
                    raise VerificationError("body must be a JSON object")
                if self.path == "/v1/enrol":
                    out = plane.enrol(
                        str(body.get("token", "")), str(body.get("host_id", "")),
                        PublicKey.model_validate(body.get("sign_key")),
                        PublicKey.model_validate(body.get("kx_key")),
                        PublicKey.model_validate(body.get("principal_key")))
                    self._send(200, out)
                elif self.path == "/v1/request":
                    self._send(200, plane.handle_request(SignedObject.parse(body)))
                elif self.path.startswith("/v1/operator/"):
                    auth = self.headers.get("Authorization", "")
                    plane.check_operator(auth.removeprefix("Bearer ").strip())
                    op = self.path.removeprefix("/v1/operator/")
                    self._send(200, plane.operator(op, body))
                else:
                    self._send(404, {"error": "not_found", "detail": self.path})
            except (RibosomeError, ValueError) as exc:
                self._send(_status_for(exc), {"error": type(exc).__name__, "detail": str(exc)})

    return Handler


def serve(plane: GovernancePlane, host: str, port: int,
          tls: ssl.SSLContext | None = None) -> ThreadingHTTPServer:
    """Start the API in a daemon thread and return the server (``.server_address`` has the port).
    With ``tls`` the API speaks only HTTPS; the handshake runs in the request's thread, under its
    timeout, so a slow client cannot stall the others."""
    httpd = ThreadingHTTPServer((host, port), make_handler(plane))
    if tls is not None:
        httpd.socket = tls.wrap_socket(httpd.socket, server_side=True,
                                       do_handshake_on_connect=False)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, name="ribosome-gov", daemon=True).start()
    return httpd


__all__ = ["TIER_RANK", "GovernancePlane", "serve"]
