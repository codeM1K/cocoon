"""The ribosome runtime: enrolment, governance sync, the sensing/planning cycle, wipe.

Requirements: LC-1..LC-3, GOV-2, GOV-3 (via state), HOST-2, SEE-2, SEE-8 (client side), AUD-1.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import sys
import threading
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ribosome.agent.actions import Handler
from ribosome.agent.audit import AuditLog
from ribosome.agent.gateway import ActionGateway
from ribosome.agent.govclient import GovClient, HttpTransport, Transport, enrol_request
from ribosome.agent.metrics import evaluate_outcomes
from ribosome.agent.planner import OLD_LOG_DAYS as OLD_LOG_DAYS_DEFAULT
from ribosome.agent.planner import Planner
from ribosome.agent.reader import LocalFact, Reader
from ribosome.agent.resources import host_busy
from ribosome.agent.sensors import (
    GitSensor,
    LogSensor,
    MaildirSensor,
    PsutilProbe,
    RawObservation,
    SystemProbe,
    SystemSensor,
    managed_dir_stats,
)
from ribosome.agent.sight import SightPolicy
from ribosome.agent.state import AuthorityState
from ribosome.agent.store import LocalStore
from ribosome.clock import DAY, Clock, system_clock
from ribosome.crypto import KxKey, SigningKey, canonical, sha256_hex
from ribosome.errors import RibosomeError, VerificationError
from ribosome.keys import (
    PRINCIPAL_LABEL,
    destroy,
    load_kx_key,
    load_signing_key,
    save_kx_key,
    save_sealed_key,
    save_signing_key,
)
from ribosome.models import ModelProvider
from ribosome.schemas.common import TIER_RANK, PublicKey, SignedObject
from ribosome.schemas.facts import Fact, UsageContribution
from ribosome.schemas.governance import TrustAnchor
from ribosome.signing import Verifier, sign_object

GOV_CA_FILE = "governance-ca.pem"  # the plane's pinned TLS certificate, in the ribosome home

DEFAULT_CONFIG = """\
[governance]
url = "{url}"
{ca}
[hive]
enabled = false
listen_host = "127.0.0.1"
listen_port = 8741
peers = []

[mirror]
port = 8742

[models.reader]
provider = "stub"

[models.planner]
provider = "stub"

[loop]
interval_s = 300
"""


@dataclass
class CycleReport:
    stage: str
    sensed: int = 0
    facts_queued: int = 0
    decisions: list[str] = field(default_factory=list)
    skipped: str = ""


def load_config(home: Path) -> dict[str, Any]:
    p = home / "config.toml"
    if not p.exists():
        return {}
    with open(p, "rb") as fh:
        return tomllib.load(fh)


def iso_week(ts: int) -> str:
    y, w, _ = dt.datetime.fromtimestamp(ts, tz=dt.UTC).isocalendar()
    return f"{y}-W{w:02d}"


class Ribosome:
    # enrolment ------------------------------------------------------------------------

    @staticmethod
    def enrol(home: Path, transport: Transport, *, token: str, host_id: str,
              anchor: TrustAnchor, principal_passphrase: str, governance_url: str = "",
              clock: Clock = system_clock, governance_ca: bytes | None = None) -> str:
        """Create keys, enrol with the governance plane and write the ribosome home.

        Returns the ribosome id. The caller must have compared the anchor fingerprint out of band.
        ``governance_ca`` is the plane's TLS certificate, pinned for every later request.
        """
        home.mkdir(parents=True, exist_ok=True)
        if (home / "certificate.json").exists():
            raise RibosomeError(f"{home} already holds an enrolled ribosome")
        sk, kx, pk = SigningKey.generate(), KxKey.generate(), SigningKey.generate()
        out = enrol_request(transport, {
            "token": token, "host_id": host_id,
            "sign_key": PublicKey.ed25519(sk.public_raw()).dump(),
            "kx_key": PublicKey.x25519(kx.public_raw()).dump(),
            "principal_key": PublicKey.ed25519(pk.public_raw()).dump(),
        })
        cert_obj = SignedObject.parse(out["certificate"])
        seed_obj = SignedObject.parse(out["seed"])
        v = Verifier(anchor)
        cert = v.certificate(cert_obj, clock())
        if cert.sign_key.raw() != sk.public_raw() or cert.kx_key.raw() != kx.public_raw():
            raise VerificationError("certificate does not certify the generated keys")
        seed = v.seed(seed_obj, cert.ribosome_id)
        if seed.who.principal_key.raw() != pk.public_raw():
            raise VerificationError("seed names another principal key")
        save_signing_key(home / "keys" / "sign.key", sk)
        save_kx_key(home / "keys" / "kx.key", kx)
        save_sealed_key(home / "keys" / "principal.key", pk, principal_passphrase,
                        PRINCIPAL_LABEL)
        (home / "anchor.json").write_text(json.dumps(anchor.dump(), indent=2), "utf-8")
        (home / "certificate.json").write_text(json.dumps(cert_obj.to_json(), indent=2), "utf-8")
        (home / "seed.json").write_text(json.dumps(seed_obj.to_json(), indent=2), "utf-8")
        if governance_ca is not None:
            (home / GOV_CA_FILE).write_bytes(governance_ca)
        if not (home / "config.toml").exists():
            ca_line = f'ca_file = "{GOV_CA_FILE}"\n' if governance_ca is not None else ""
            (home / "config.toml").write_text(
                DEFAULT_CONFIG.format(url=governance_url or anchor.governance_url, ca=ca_line),
                "utf-8")
        return cert.ribosome_id

    # construction ---------------------------------------------------------------------

    def __init__(
        self,
        home: Path,
        *,
        clock: Clock = system_clock,
        transport: Transport | None = None,
        reader_provider: ModelProvider | None = None,
        planner_provider: ModelProvider | None = None,
        probe: SystemProbe | None = None,
        extra_handlers: list[Handler] | None = None,
        check_host_busy: bool = True,
    ) -> None:
        if (home / "WIPED").exists():
            raise RibosomeError("this ribosome was wiped by apoptosis; re-enrol to continue")
        self.home = home
        self.clock = clock
        self.config = load_config(home)
        self.anchor = TrustAnchor.model_validate_json((home / "anchor.json").read_text("utf-8"))
        cert_obj = SignedObject.parse(json.loads((home / "certificate.json").read_text("utf-8")))
        seed_obj = SignedObject.parse(json.loads((home / "seed.json").read_text("utf-8")))
        self.sign_key = load_signing_key(home / "keys" / "sign.key")
        self.kx_key = load_kx_key(home / "keys" / "kx.key")
        self.store = LocalStore.open(home, clock)
        self.audit = AuditLog(home / "audit.jsonl", clock)
        self.state = AuthorityState(self.anchor, cert_obj, seed_obj, self.store, self.audit, clock)
        if self.state.cert.sign_key.raw() != self.sign_key.public_raw():
            raise VerificationError("signing key does not match the certificate")
        self.sight = SightPolicy(self.state, self.store, self.audit)
        self.reader = Reader(reader_provider, self.audit)
        self.planner = Planner(self.state.seed, self.state.valid_genome, self.store, self.audit,
                               planner_provider, clock)
        self.gateway = ActionGateway(self.state, self.store, self.audit, clock, extra_handlers)
        self.system_sensor = SystemSensor(probe or PsutilProbe(self.state.cert.host_kind),
                                          self.state.cert.host_kind)
        if transport is None:
            gov_cfg = self.config.get("governance", {})
            url = gov_cfg.get("url") or self.anchor.governance_url
            ca = gov_cfg.get("ca_file")
            transport = HttpTransport(str(url), ca_file=str(home / ca) if ca else None)
        self.gov = GovClient(transport, self.sign_key, lambda: self.state.cert_obj, clock)
        self.check_host_busy = check_host_busy
        self.connected = False
        self.wiped = False
        self.relay_hook: Any = None  # set by the hive node to forward governance objects
        self.lock = threading.RLock()  # serialises the loop, the Mirror and the hive
        self.source_errors: dict[str, str] = {}  # source id -> why it cannot be read

    def run_forever(self, stop: threading.Event, interval_s: int | None = None) -> None:
        """Main loop: sync, then cycle, then sleep. Stops on ``stop`` or after a wipe."""
        interval = interval_s or int(self.config.get("loop", {}).get("interval_s", 300))
        while not stop.is_set() and not self.wiped:
            try:
                with self.lock:
                    self.sync()
                    if not self.wiped:
                        self.cycle()
            except Exception as exc:  # the loop must outlive any single failure
                with contextlib.suppress(Exception):
                    self.audit.append("loop_error", error=type(exc).__name__)
            stop.wait(interval)

    @property
    def ribosome_id(self) -> str:
        return self.state.ribosome_id

    def stage(self) -> str:
        return self.state.stage(self.sight.grant() is not None)

    # governance objects from any channel (API or hive) ---------------------------------

    def accept_object(self, obj: SignedObject) -> bool:
        """Apply a relayed or fetched governance object. Returns True if it was new here, and so
        is to be forwarded to peers (HIV-5). Halt and resume orders are new the first time this
        ribosome sees them, whether or not they name it: they flood to every reachable ribosome,
        so that one cut off from the plane still learns of a halt meant for it (RIB-TR-016
        TR-M5)."""
        if obj.kind == "genome":
            return self.state.accept_genome(obj)
        if obj.kind == "revocation_list":
            return self.state.accept_revocations(obj)
        if obj.kind == "halt_order":
            order = self.state.accept_halt(obj)
            first = self.state.first_sight("halt", self.state.verifier.halt(obj).halt_id)
            if order is not None and order.wipe:
                self.wipe()  # after first_sight: the wipe takes the store with it
            return first or order is not None
        if obj.kind == "resume_order":
            lifted = self.state.accept_resume(obj)
            first = self.state.first_sight("resume", self.state.verifier.resume(obj).halt_id)
            return first or lifted
        raise VerificationError(f"not a governance object: {obj.kind}")

    def _relay(self, obj: SignedObject) -> None:
        if self.relay_hook is not None:
            self.relay_hook(obj)

    # sync with the governance plane ----------------------------------------------------

    def sync(self) -> bool:
        """Pull signed objects and grants; push events, facts and audit head.

        Returns False when the governance plane is unreachable (disconnected mode).
        """
        if self.wiped:
            return False
        # Each step stands alone: a refusal in one (e.g. a renewal outside the grace period)
        # must not stop the others. Only an unreachable plane aborts the whole sync.
        steps = (
            ("orders", self._sync_orders),
            ("genome", self._sync_genome),
            ("revocations", self._sync_revocations),
            ("renew", self._renew_if_needed),
            ("grants", self._sync_grants),
            ("events", self._sync_events),
            ("facts", self._publish_facts),
            ("audit_anchor", self._sync_audit_anchor),
        )
        for name, step in steps:
            if self.wiped:
                return False
            try:
                step()
            except OSError:
                self.connected = False
                self.audit.append("governance_unreachable", step=name)
                return False
            except (RibosomeError, ValueError) as exc:
                self.audit.append("sync_error", step=name, error=type(exc).__name__)
        self.connected = True
        return True

    def refresh_orders(self) -> None:
        """Fetch halt and resume orders now. Called before an action the principal approves
        runs, so that a halt published since the last cycle stops it (RIB-TR-015 TR-V8). An
        unreachable plane leaves the orders already held in force."""
        with self.lock:
            try:
                self._sync_orders()
            except OSError:
                self.connected = False

    def _sync_orders(self) -> None:
        for raw in self.gov.get("/v1/orders").get("orders", []):
            try:
                obj = SignedObject.parse(raw)
                if self.accept_object(obj):
                    self._relay(obj)
            except VerificationError:
                self.audit.append("order_rejected")
            if self.wiped:
                return

    def _sync_genome(self) -> None:
        genome = self.gov.get("/v1/genome").get("genome")
        if genome:
            try:
                obj = SignedObject.parse(genome)
                if self.state.accept_genome(obj):
                    self._relay(obj)
            except VerificationError:
                self.audit.append("genome_rejected")

    def _sync_revocations(self) -> None:
        rl = SignedObject.parse(self.gov.get("/v1/revocations")["revocations"])
        if self.state.accept_revocations(rl):
            self._relay(rl)

    def _sync_grants(self) -> None:
        grants = self.gov.request("fetch_grants").get("grants", [])
        self.state.accept_grants([SignedObject.parse(g) for g in grants])

    def _sync_events(self) -> None:
        outbox = self.gateway.outbox()
        if outbox:
            self.gov.request("report_events", {"events": outbox})
            self.gateway.ack_outbox([e["event_id"] for e in outbox])

    def _sync_audit_anchor(self) -> None:
        seq, head = self.audit.head()
        if seq >= 0:
            self.gov.request("anchor_audit", {"seq": seq, "head": head})

    def _renew_if_needed(self) -> None:
        c = self.state.cert
        if self.clock() > c.issued_at + (c.expires_at - c.issued_at) // 2:
            out = self.gov.request("renew")
            self.state.replace_certificate(SignedObject.parse(out["certificate"]))
            (self.home / "certificate.json").write_text(
                json.dumps(self.state.cert_obj.to_json(), indent=2), "utf-8")

    # facts publication (S0 only; SEE-2, SEE-9) ------------------------------------------

    def _sign_fact(self, kind: str, data: dict[str, Any], observed_at: int) -> dict[str, Any]:
        """Facts are signed at publication, with the certificate current at that moment, so a
        renewal between sensing and publication cannot invalidate them."""
        host = self.state.cert.host_id
        fid = sha256_hex(canonical({"h": host, "k": kind, "d": data}))
        body = Fact.model_validate({
            "fact_id": fid, "writer": self.ribosome_id, "subject_host": host, "kind": kind,
            "observed_at": observed_at, "data": data})
        return sign_object("fact", body, [self.sign_key], cert=self.state.cert_obj).to_json()

    def _publish_facts(self) -> None:
        queued: list[dict[str, Any]] = self.store.kv_get("fact_outbox", [])
        if queued:
            signed = [self._sign_fact(q["kind"], q["data"], int(q["observed_at"]))
                      for q in queued]
            out = self.gov.request("publish_facts", {"facts": signed})
            self.store.kv_set("fact_outbox", [])
            if out.get("rejected"):
                self.audit.append("facts_rejected", count=len(out["rejected"]))
        usage: list[dict[str, Any]] = self.store.kv_get("usage_outbox", [])
        if usage:
            self.gov.request("contribute_usage", {"contributions": usage})
            self.store.kv_set("usage_outbox", [])

    def _usage_contributions(self, flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Endpoint S1: which catalogued services this role used this week (SEE-8)."""
        try:
            catalog = self.gov.request("catalog").get("services", [])
        except (OSError, RibosomeError):
            return []
        index = {(c["address"], int(c["port"])): c["service"] for c in catalog}
        used = sorted({index[(f["remote_addr"], int(f["remote_port"]))] for f in flows
                       if (f["remote_addr"], int(f["remote_port"])) in index})
        period = iso_week(self.clock())
        sent: list[str] = self.store.kv_get("usage_sent", [])
        out = []
        for svc in used:
            mark = f"{period}|{svc}"
            if mark in sent:
                continue
            out.append(UsageContribution(role=self.state.cert.role, service=svc[:512],
                                         period=period).dump())
            sent.append(mark)
        self.store.kv_set("usage_sent", sent[-2000:])
        return out

    # the cycle ------------------------------------------------------------------------

    def cycle(self) -> CycleReport:
        report = CycleReport(stage=self.stage())
        if self.wiped:
            report.skipped = "wiped"
            return report
        if self.state.halted or self.state.paused:
            report.skipped = "halted_or_paused"
            return report
        sources = self.sight.effective_sources()
        if not sources:
            report.skipped = "no_sight_grant"  # LC-2
            return report
        if self.check_host_busy and host_busy(self.state.seed.bounds.cpu_backoff_percent):
            self.audit.append("cycle_skipped_busy")  # HOST-2
            report.skipped = "host_busy"
            return report
        now = self.clock()
        g = self.state.held_genome()
        never = tuple(g.never_patterns) if g else ()
        retention = (g.privacy.retention_days if g else 30) * DAY
        observations: list[RawObservation] = []
        for src in sources:
            try:
                observations += self._collect(src, now, never, report)
            except Exception as exc:  # one bad source must not stop the others
                self._source_failed(src.source.source_id, exc)
            else:
                self._source_ok(src.source.source_id)
        for obs in observations:
            try:
                fact = self.reader.read(obs)
            except Exception as exc:
                self.audit.append("reader_error", source_id=obs.source_id,
                                  error=type(exc).__name__)
                continue
            self.store.put("fact", fact.to_json(), tier=fact.tier, source=fact.source_id,
                           expires_at=now + retention, rec_id="fac-" + fact.fact_id)
            if TIER_RANK[fact.tier] >= TIER_RANK["S1"]:
                self.audit.append("observed", fact_id=fact.fact_id, source_id=fact.source_id,
                                  tier=fact.tier, kind=fact.kind)
        report.sensed = len(observations)
        return self._plan_and_act(report, now)

    def _source_failed(self, source_id: str, exc: Exception) -> None:
        """Audit and report a source that cannot be read, once per change, so the principal
        and the host's administrator learn why it yields nothing (RIB-TR-015 TR-V3)."""
        reason = getattr(exc, "code", None) or type(exc).__name__
        if self.source_errors.get(source_id) == reason:
            return
        self.source_errors[source_id] = reason
        self.audit.append("sensor_error", source_id=source_id, error=type(exc).__name__,
                          reason=reason)
        print(f"ribosome: source {source_id} cannot be read: {reason}", file=sys.stderr)

    def _source_ok(self, source_id: str) -> None:
        if self.source_errors.pop(source_id, None) is not None:
            self.audit.append("sensor_recovered", source_id=source_id)
            print(f"ribosome: source {source_id} is readable again", file=sys.stderr)

    def _collect(self, src: Any, now: int, never: tuple[str, ...],
                 report: CycleReport) -> list[RawObservation]:
        kind = src.source.kind
        if kind == "system":
            facts, flows = self.system_sensor.collect()
            queued = self.store.kv_get("fact_outbox", [])
            queued += [{"kind": k, "data": d, "observed_at": now} for k, d in facts]
            self.store.kv_set("fact_outbox", queued[-5000:])
            report.facts_queued += len(facts)
            if self.state.cert.host_kind == "endpoint" and \
                    TIER_RANK[src.tier] >= TIER_RANK["S1"]:
                usage = self.store.kv_get("usage_outbox", [])
                self.store.kv_set("usage_outbox", usage + self._usage_contributions(flows))
            return []
        if kind == "git":
            return GitSensor(src, self.store).collect(now)
        if kind == "logfile":
            return LogSensor(src, self.store).collect(now)
        if kind == "maildir":
            sensor = MaildirSensor(src, self.store, never)
            observations = sensor.collect(now)
            if sensor.unreadable:
                self.audit.append("source_items_unreadable", source_id=src.source.source_id,
                                  count=sensor.unreadable)
            return observations
        return []

    def _plan_and_act(self, report: CycleReport, now: int) -> CycleReport:
        local_facts = [LocalFact.from_json(r.body) for r in self.store.records("fact")]
        dir_stats = {d: managed_dir_stats(d, OLD_LOG_DAYS_DEFAULT, now)
                     for d in self.state.seed.bounds.managed_dirs}
        rungs = {name: self.state.effective_rung(name) for name in self.state.rungs()}
        for req in self.planner.plan(local_facts, dir_stats, rungs):
            d = self.gateway.submit(req)
            report.decisions.append(f"{req.action_class}:{d.status}")
            if d.status != "rejected":
                self.planner.mark_planned(req.dedupe_key)
                if req.mode == "report":
                    self.store.kv_set("last_note_day", now // DAY)
        evaluate_outcomes(self.store, local_facts, dir_stats, now)
        self.store.purge_expired()  # SEE-6
        report.stage = self.stage()
        return report

    # apoptosis (LC-3) -----------------------------------------------------------------

    def wipe(self) -> None:
        """Destroy keys and store, then mark the home as wiped."""
        self.wiped = True
        with contextlib.suppress(Exception):  # closing must not prevent the wipe
            self.store.close()
        LocalStore.wipe(self.home)
        for name in ("sign.key", "kx.key", "principal.key"):
            destroy(self.home / "keys" / name)
        (self.home / "WIPED").write_text(str(self.clock()), "utf-8")
