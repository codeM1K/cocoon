"""Command-line interface. Passphrases come from ``RIBOSOME_PASSPHRASE`` or an interactive prompt.

Run ``ribosome --help`` for the command list.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import hashlib
import json
import os
import signal
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import ribosome
from ribosome.clock import system_clock
from ribosome.crypto import SigningKey, random_id
from ribosome.errors import RibosomeError
from ribosome.keys import ANCHOR_KEY_LABEL, load_sealed_key, save_sealed_key, sealed_key_public


def _passphrase(prompt: str = "Passphrase: ") -> str:
    env = os.environ.get("RIBOSOME_PASSPHRASE")
    if env:
        return env
    return getpass.getpass(prompt)


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- governance


def cmd_gov_keygen(a: argparse.Namespace) -> int:
    key = SigningKey.generate()
    save_sealed_key(Path(a.out), key, _passphrase("New key passphrase: "), ANCHOR_KEY_LABEL)
    kid, pub = sealed_key_public(Path(a.out))
    print(json.dumps({"kid": kid, "pub": pub}))
    return 0


def _pub_of(path: str) -> Any:
    from ribosome.crypto import unb64u
    from ribosome.schemas.common import PublicKey

    _kid, pub = sealed_key_public(Path(path))
    return PublicKey.ed25519(unb64u(pub))


def cmd_gov_anchor(a: argparse.Namespace) -> int:
    from ribosome.governance.authority import anchor_fingerprint, build_anchor

    anchor = build_anchor(a.enterprise, [_pub_of(k) for k in a.genome_keys], a.genome_threshold,
                          [_pub_of(k) for k in a.halt_keys], a.halt_threshold,
                          [_pub_of(a.ca_key)], [_pub_of(a.ledger_key)], a.url)
    _write_json(Path(a.out), anchor.dump())
    print("anchor fingerprint:", anchor_fingerprint(anchor))
    return 0


def cmd_gov_genome_template(a: argparse.Namespace) -> int:
    from ribosome.governance.defaults import default_genome

    g = default_genome(system_clock(), version=a.version)
    _write_json(Path(a.out), g.dump())
    return 0


def cmd_gov_sign(a: argparse.Namespace) -> int:
    """Offline signing by one key holder; combine detached signatures with ``gov combine``."""
    from ribosome.signing import sign_object

    body = _read_json(Path(a.input))
    key = load_sealed_key(Path(a.key), _passphrase(), ANCHOR_KEY_LABEL)
    _write_json(Path(a.out), sign_object(a.kind, body, [key]).to_json())
    return 0


def cmd_gov_combine(a: argparse.Namespace) -> int:
    from ribosome.schemas.common import SignedObject
    from ribosome.signing import combine

    objs = [SignedObject.parse(_read_json(Path(p))) for p in a.inputs]
    _write_json(Path(a.out), combine(objs).to_json())
    return 0


def cmd_gov_halt_body(a: argparse.Namespace) -> int:
    from ribosome.governance.authority import make_halt
    from ribosome.schemas.governance import HaltScope

    scope = HaltScope(all=not a.ribosome_ids, ribosome_ids=a.ribosome_ids or [])
    _write_json(Path(a.out), make_halt(scope, a.wipe, a.reason, system_clock()).dump())
    return 0


def cmd_gov_resume_body(a: argparse.Namespace) -> int:
    """The body of a resume order for one halt; sign it with Genome keys up to the threshold."""
    from ribosome.schemas.governance import ResumeOrder

    order = ResumeOrder(resume_id="resume-" + random_id(8), halt_id=a.halt_id,
                        issued_at=system_clock())
    _write_json(Path(a.out), order.dump())
    return 0


def cmd_gov_init(a: argparse.Namespace) -> int:
    """Development set-up: all keys in one directory. Production keeps Genome and halt keys
    with separate key holders (RIB-LCM-011 §8)."""
    from ribosome.governance.authority import anchor_fingerprint, build_anchor, sign_genome
    from ribosome.governance.defaults import default_genome
    from ribosome.keys import write_secret
    from ribosome.schemas.common import PublicKey

    d = Path(a.dir)
    pp = _passphrase("Passphrase for all development keys: ")
    keys: dict[str, SigningKey] = {}
    names = [f"genome-{i + 1}" for i in range(a.genome_keys)] + ["halt-1", "ca", "ledger"]
    for name in names:
        keys[name] = SigningKey.generate()
        save_sealed_key(d / "keys" / f"{name}.key", keys[name], pp, ANCHOR_KEY_LABEL)
    pub = {n: PublicKey.ed25519(k.public_raw()) for n, k in keys.items()}
    anchor = build_anchor(a.enterprise, [pub[f"genome-{i + 1}"] for i in range(a.genome_keys)],
                          a.genome_threshold, [pub["halt-1"]], 1, [pub["ca"]], [pub["ledger"]],
                          a.url)
    _write_json(d / "anchor.json", anchor.dump())
    genome = sign_genome(default_genome(system_clock()),
                         [keys[f"genome-{i + 1}"] for i in range(a.genome_threshold)])
    _write_json(d / "genome.signed.json", genome.to_json())
    write_secret(d / "operator.token", random_id(32).encode())
    print("governance directory:", d)
    print("anchor fingerprint:", anchor_fingerprint(anchor))
    return 0


def cmd_gov_serve(a: argparse.Namespace) -> int:
    from ribosome.governance.server import GovernancePlane, serve
    from ribosome.governance.store import GovStore
    from ribosome.keys import read_secret
    from ribosome.schemas.common import SignedObject
    from ribosome.schemas.governance import TrustAnchor

    d = Path(a.dir)
    pp = _passphrase("Passphrase for the CA and ledger keys: ")
    anchor = TrustAnchor.model_validate(_read_json(d / "anchor.json"))
    plane = GovernancePlane(
        GovStore(d / "governance.db"), anchor,
        load_sealed_key(d / "keys" / "ca.key", pp, ANCHOR_KEY_LABEL),
        load_sealed_key(d / "keys" / "ledger.key", pp, ANCHOR_KEY_LABEL),
        read_secret(d / "operator.token").decode())
    signed = d / "genome.signed.json"
    if signed.exists() and plane.current_genome_obj() is None:
        plane.publish_genome(SignedObject.parse(_read_json(signed)))
    if bool(a.tls_cert) != bool(a.tls_key):
        print("--tls-cert and --tls-key go together", file=sys.stderr)
        return 2
    tls = None
    if a.tls_cert:
        from ribosome.governance.tls import server_context

        tls = server_context(Path(a.tls_cert), Path(a.tls_key))
    httpd = serve(plane, a.host, a.port, tls)
    scheme = "https" if tls else "http"
    print(f"governance API on {scheme}://{a.host}:{httpd.server_address[1]}  (Ctrl+C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        httpd.shutdown()
    return 0


def cmd_gov_op(a: argparse.Namespace) -> int:
    from ribosome.agent.govclient import HttpTransport
    from ribosome.keys import read_secret

    token = read_secret(Path(a.token_file)).decode()
    raw = Path(a.args[1:]).read_text(encoding="utf-8") if a.args.startswith("@") else a.args
    args = json.loads(raw) if raw else {}
    status, out = HttpTransport(a.url, ca_file=a.ca_file)(
        "POST", f"/v1/operator/{a.op}", args, {"Authorization": f"Bearer {token}"})
    print(json.dumps(out, indent=2))
    return 0 if status == 200 else 1


def cmd_gov_tls_cert(a: argparse.Namespace) -> int:
    """Development set-up: a self-signed certificate for the plane's addresses. Ribosomes pin it
    (``ribosome enrol --ca-file``); publish its fingerprint out of band with the anchor's."""
    from ribosome.governance.tls import fingerprint, make_self_signed
    from ribosome.keys import write_private

    cert, key = make_self_signed(a.host)
    d = Path(a.dir) / "tls"
    write_private(d / "key.pem", key)
    d.mkdir(parents=True, exist_ok=True)
    (d / "cert.pem").write_bytes(cert)
    print("certificate:", d / "cert.pem")
    print("TLS fingerprint:", fingerprint(cert))
    return 0


# --------------------------------------------------------------------------- ribosome


def cmd_enrol(a: argparse.Namespace) -> int:
    from ribosome.agent.govclient import HttpTransport
    from ribosome.agent.runtime import Ribosome
    from ribosome.governance.authority import anchor_fingerprint
    from ribosome.schemas.governance import TrustAnchor

    anchor = TrustAnchor.model_validate(_read_json(Path(a.anchor)))
    fp = anchor_fingerprint(anchor)
    if fp != a.fingerprint:
        print(f"anchor fingerprint mismatch: {fp}", file=sys.stderr)
        return 2
    ca = Path(a.ca_file).read_bytes() if a.ca_file else None
    cid = Ribosome.enrol(Path(a.home), HttpTransport(a.gov, ca_file=a.ca_file), token=a.token,
                       host_id=a.host_id, anchor=anchor,
                       principal_passphrase=_passphrase("Principal passphrase: "),
                       governance_url=a.gov, governance_ca=ca)
    print("enrolled:", cid)
    return 0


def _ribosome(home: str) -> Any:
    from ribosome.agent.runtime import Ribosome

    return Ribosome(Path(home))


@contextlib.contextmanager
def _opened(home: str) -> Iterator[Any]:
    """The ribosome at ``home`` for one command; its store is closed afterwards."""
    c = _ribosome(home)
    try:
        yield c
    finally:
        c.store.close()


def cmd_principal_grant(a: argparse.Namespace) -> int:
    from ribosome.agent.principal import load_principal_key, sign_sight_grant
    from ribosome.schemas.governance import SightSource

    sources = []
    for spec in a.source:
        sid, kind, tier, location = spec.split(":", 3)
        sources.append(SightSource.model_validate(
            {"source_id": sid, "kind": kind, "location": location, "tier": tier}))
    with _opened(a.home) as c:
        key = load_principal_key(c.home, _passphrase("Principal passphrase: "))
        c.sight.install_grant(sign_sight_grant(key, c.ribosome_id, sources, c.clock()))
    print("sight granted:", ", ".join(s.source_id for s in sources))
    return 0


def cmd_principal_promote(a: argparse.Namespace) -> int:
    from ribosome.agent.principal import load_principal_key, sign_promotion

    with _opened(a.home) as c:
        key = load_principal_key(c.home, _passphrase("Principal passphrase: "))
        c.sync()
        out = c.gov.request("promote", {"approval": sign_promotion(
            key, c.ribosome_id, a.action_class, a.rung, c.clock()).to_json()})
        c.sync()
    print(json.dumps(out["grant"]["body"], indent=2))
    return 0


def cmd_principal_approve(a: argparse.Namespace) -> int:
    from ribosome.agent.principal import load_principal_key, sign_action_approval

    with _opened(a.home) as c:
        rec = c.store.get(a.action)
        key = load_principal_key(c.home, _passphrase("Principal passphrase: "))
        c.refresh_orders()  # a halt published since the ribosome's last cycle stops it
        d = c.gateway.approve(rec.id, sign_action_approval(
            key, c.ribosome_id, rec.id, rec.body["request"]["action_class"],
            rec.body["params_digest"], c.clock()))
    print(d.status, d.reason)
    return 0


def start_hive(c: Any, cfg: dict[str, Any]) -> Any:
    """Start the hive node if ``[hive] enabled``. A compute ribosome serves the models in
    ``[hive.serve."<name>"]`` (each a direct runtime, normally on its own loopback interface);
    a ribosome with ``[models.reader] provider = "hive"`` sends its reader's requests, end-to-end
    encrypted, to a compute ribosome cleared for their tier (SEE-2, HIV-6)."""
    from ribosome.hive.inference import HiveProvider
    from ribosome.hive.node import HiveNode
    from ribosome.models import provider_from_config

    hive_cfg = cfg.get("hive", {})
    if not hive_cfg.get("enabled"):
        return None
    served = {str(name): provider_from_config(m)
              for name, m in hive_cfg.get("serve", {}).items()}
    if served and not c.state.cert.serves_inference:
        print("[hive.serve] ignored: this ribosome's certificate does not authorise inference")
    node = HiveNode(c, str(hive_cfg.get("listen_host", "127.0.0.1")),
                    int(hive_cfg.get("listen_port", 8741)), list(hive_cfg.get("peers", [])),
                    providers=served, advertise_host=hive_cfg.get("advertise_host"))
    node.start()
    node.advertise()
    reader_cfg = cfg.get("models", {}).get("reader", {})
    if reader_cfg.get("provider") == "hive":
        c.reader.provider = HiveProvider(node, str(reader_cfg["model"]))
    return node


def cmd_run(a: argparse.Namespace) -> int:
    from ribosome.agent.mirror import MirrorServer
    from ribosome.agent.resources import apply_limits
    from ribosome.agent.runtime import Ribosome
    from ribosome.models import provider_from_config

    home = Path(a.home)
    probe = Ribosome(home)
    limits = apply_limits(probe.state.seed.bounds.memory_limit_mb)  # HOST-1
    probe.store.close()
    cfg = probe.config
    models = cfg.get("models", {})
    reader_cfg = models.get("reader", {})
    via_hive = reader_cfg.get("provider") == "hive"
    if via_hive and not cfg.get("hive", {}).get("enabled"):
        print('[models.reader] provider = "hive" needs [hive] enabled = true')
        return 2
    c = Ribosome(home, reader_provider=None if via_hive else provider_from_config(reader_cfg),
               planner_provider=provider_from_config(models.get("planner", {})))
    print(f"ribosome {c.ribosome_id}: memory limit {limits.memory_limit_mb} MB "
          f"({'applied' if limits.memory_limit_applied else 'NOT applied'}), "
          f"priority {'lowered' if limits.priority_lowered else 'unchanged'}")
    if a.once and not via_hive:
        c.sync()
        print(c.cycle())
        return 0
    node = start_hive(c, cfg)
    if a.once:
        c.sync()
        print(c.cycle())
        if node is not None:
            node.stop()
        return 0
    stop = threading.Event()
    # systemd stops a service with SIGTERM: finish the cycle in progress, then shut down
    # cleanly, as on Ctrl+C (RIB-TR-015 TR-V5)
    signal.signal(signal.SIGTERM, lambda _sig, _frame: stop.set())
    mirror = MirrorServer(c, int(cfg.get("mirror", {}).get("port", 8742)))
    mirror.start()
    announce_mirror(mirror.login_url, home, sys.stdout)
    try:
        c.run_forever(stop)
    except KeyboardInterrupt:
        stop.set()
    finally:
        mirror.stop()
        if node is not None:
            node.stop()
        c.store.close()
    print(f"ribosome {c.ribosome_id}: stopped")
    return 0


MIRROR_LOGIN_FILE = "mirror-login.url"


def announce_mirror(login_url: str, home: Path, out: Any) -> Path:
    """MIR-3: the sign-in link reaches the principal only. It is written to a file only the
    ribosome's user can read, and printed only to an interactive terminal: the output of a
    service goes to a journal that other administrators can read (RIB-TR-015 TR-V1)."""
    from ribosome.keys import write_private

    path = home / MIRROR_LOGIN_FILE
    write_private(path, (login_url + "\n").encode("utf-8"))
    port = login_url.split("://", 1)[1].split("/", 1)[0]
    isatty = getattr(out, "isatty", None)
    if isatty is not None and isatty():
        print(f"Mirror (open this link; it signs you in): {login_url}", file=out)
    else:
        print(f"Mirror on http://{port}; its sign-in link is in {path} (owner only)", file=out)
    return path


def cmd_status(a: argparse.Namespace) -> int:
    with _opened(a.home) as c:
        print(json.dumps({
            "ribosome_id": c.ribosome_id, "host": c.state.cert.host_id, "stage": c.stage(),
            "rungs": c.state.rungs(), "halted": c.state.halted, "paused": c.state.paused,
            "sources": [s.source.source_id for s in c.sight.effective_sources()],
        }, indent=2))
    return 0


def cmd_audit(a: argparse.Namespace) -> int:
    from ribosome.agent.audit import AuditLog

    path = Path(a.home) / "audit.jsonl"
    if a.action == "verify":
        print("audit chain intact; last sequence", AuditLog.verify(path))
    else:
        for e in AuditLog(path).export_soc():
            print(json.dumps(e, sort_keys=True))
    return 0


def declaration(home: Path) -> dict[str, Any]:
    """VIS-1: what security operations needs to recognise this agent."""
    from ribosome.agent.runtime import load_config
    from ribosome.schemas.common import SignedObject

    cfg = load_config(home)
    cert = SignedObject.parse(_read_json(home / "certificate.json"))
    pkg = Path(ribosome.__file__).parent
    hashes = {str(p.relative_to(pkg.parent)).replace("\\", "/"):
              hashlib.sha256(p.read_bytes()).hexdigest()
              for p in sorted(pkg.rglob("*.py"))}
    hive = cfg.get("hive", {})
    models = cfg.get("models", {})
    return {
        "product": "ribosome", "version": ribosome.__version__,
        "ribosome_id": cert.body["ribosome_id"], "host_id": cert.body["host_id"],
        "interpreter": sys.executable,
        "code_sha256": hashes,
        "listening": [
            {"purpose": "mirror", "address": "127.0.0.1",
             "port": int(cfg.get("mirror", {}).get("port", 8742))},
            *([{"purpose": "hive", "address": hive.get("listen_host", "127.0.0.1"),
                "port": int(hive.get("listen_port", 8741))}] if hive.get("enabled") else []),
        ],
        "outbound": {
            "governance": cfg.get("governance", {}).get("url"),
            "hive_peers": list(hive.get("peers", [])) if hive.get("enabled") else [],
            "model_runtimes": sorted({str(m.get("url")) for m in models.values()
                                      if isinstance(m, dict) and m.get("url")}),
        },
        "kernel_components": [],
    }


def cmd_declare(a: argparse.Namespace) -> int:
    print(json.dumps(declaration(Path(a.home)), indent=2))
    return 0


def cmd_demo(a: argparse.Namespace) -> int:
    from ribosome.demo import run_demo

    return run_demo(Path(a.dir), a.ollama, a.model)


# --------------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ribosome", description=f"Ribosome {ribosome.__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    gov = sub.add_parser("gov", help="governance plane").add_subparsers(dest="gcmd", required=True)
    s = gov.add_parser("keygen", help="generate one sealed anchor key")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_gov_keygen)
    s = gov.add_parser("anchor", help="assemble the trust anchor from public keys")
    s.add_argument("--enterprise", required=True)
    s.add_argument("--genome-keys", nargs="+", required=True)
    s.add_argument("--genome-threshold", type=int, required=True)
    s.add_argument("--halt-keys", nargs="+", required=True)
    s.add_argument("--halt-threshold", type=int, default=1)
    s.add_argument("--ca-key", required=True)
    s.add_argument("--ledger-key", required=True)
    s.add_argument("--url", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_gov_anchor)
    s = gov.add_parser("genome-template", help="write a Genome body to edit")
    s.add_argument("--out", required=True)
    s.add_argument("--version", type=int, default=1)
    s.set_defaults(fn=cmd_gov_genome_template)
    s = gov.add_parser("sign", help="sign a body offline with one anchor key")
    s.add_argument("--kind", required=True, choices=["genome", "halt_order", "resume_order"])
    s.add_argument("--in", dest="input", required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_gov_sign)
    s = gov.add_parser("combine", help="combine detached signatures")
    s.add_argument("--in", dest="inputs", nargs="+", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_gov_combine)
    s = gov.add_parser("halt-body", help="write a halt order body to sign")
    s.add_argument("--out", required=True)
    s.add_argument("--wipe", action="store_true")
    s.add_argument("--reason", default="")
    s.add_argument("--ribosome-ids", nargs="*")
    s.set_defaults(fn=cmd_gov_halt_body)
    s = gov.add_parser("resume-body", help="write a resume order body to sign")
    s.add_argument("--halt-id", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_gov_resume_body)
    s = gov.add_parser("init", help="development set-up of a governance directory")
    s.add_argument("--dir", required=True)
    s.add_argument("--enterprise", required=True)
    s.add_argument("--url", default="http://127.0.0.1:8740")
    s.add_argument("--genome-keys", type=int, default=3)
    s.add_argument("--genome-threshold", type=int, default=2)
    s.set_defaults(fn=cmd_gov_init)
    s = gov.add_parser("serve", help="run the governance API")
    s.add_argument("--dir", required=True)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8740)
    s.add_argument("--tls-cert", help="serve HTTPS with this certificate (PEM)")
    s.add_argument("--tls-key", help="private key of --tls-cert (PEM)")
    s.set_defaults(fn=cmd_gov_serve)
    s = gov.add_parser("tls-cert", help="self-signed TLS certificate for the governance API")
    s.add_argument("--dir", required=True)
    s.add_argument("--host", action="append", required=True,
                   help="an address or DNS name ribosomes use for the plane (repeatable)")
    s.set_defaults(fn=cmd_gov_tls_cert)
    s = gov.add_parser("op", help="call an operator operation")
    s.add_argument("--url", required=True)
    s.add_argument("--token-file", required=True)
    s.add_argument("--ca-file", help="the plane's TLS certificate, for an https URL")
    s.add_argument("op")
    s.add_argument("--args", default="", help="JSON arguments, or @file to read them from a file")
    s.set_defaults(fn=cmd_gov_op)

    s = sub.add_parser("enrol", help="enrol this host")
    s.add_argument("--home", required=True)
    s.add_argument("--gov", required=True)
    s.add_argument("--token", required=True)
    s.add_argument("--host-id", required=True)
    s.add_argument("--anchor", required=True)
    s.add_argument("--fingerprint", required=True)
    s.add_argument("--ca-file", help="the plane's TLS certificate, pinned for an https URL")
    s.set_defaults(fn=cmd_enrol)

    pr = sub.add_parser("principal", help="principal operations").add_subparsers(
        dest="pcmd", required=True)
    s = pr.add_parser("grant", help="sign a sight grant")
    s.add_argument("--home", required=True)
    s.add_argument("--source", nargs="+", required=True,
                   help="source_id:kind:tier:location, e.g. repo:git:S1:/home/me/project")
    s.set_defaults(fn=cmd_principal_grant)
    s = pr.add_parser("promote", help="sign a promotion approval")
    s.add_argument("--home", required=True)
    s.add_argument("--class", dest="action_class", required=True)
    s.add_argument("--rung", type=int, required=True)
    s.set_defaults(fn=cmd_principal_promote)
    s = pr.add_parser("approve", help="approve a pending action")
    s.add_argument("--home", required=True)
    s.add_argument("--action", required=True)
    s.set_defaults(fn=cmd_principal_approve)

    s = sub.add_parser("run", help="run the ribosome (Mirror, optional hive, loop)")
    s.add_argument("--home", required=True)
    s.add_argument("--once", action="store_true")
    s.set_defaults(fn=cmd_run)
    s = sub.add_parser("status", help="stage, rungs and sources")
    s.add_argument("--home", required=True)
    s.set_defaults(fn=cmd_status)
    s = sub.add_parser("audit", help="verify or export the audit log")
    s.add_argument("action", choices=["verify", "export"])
    s.add_argument("--home", required=True)
    s.set_defaults(fn=cmd_audit)
    s = sub.add_parser("declare", help="declaration manifest for security operations (VIS-1)")
    s.add_argument("--home", required=True)
    s.set_defaults(fn=cmd_declare)
    s = sub.add_parser("demo", help="run the end-to-end demonstration in a directory")
    s.add_argument("--dir", required=True)
    s.add_argument("--ollama", help="Ollama URL the demo's compute host serves a model from")
    s.add_argument("--model", help="model name on that Ollama server, e.g. gemma4:31b")
    s.set_defaults(fn=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")  # legacy console code pages
    args = build_parser().parse_args(argv)
    try:
        rc: int = args.fn(args)
    except (RibosomeError, OSError) as exc:  # a refusal or an outage: say why (RIB-TR-015 TR-V6)
        print(f"ribosome: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
