"""Running a ribosome as a service (RIB-TR-015): the Mirror sign-in link stays private, SIGTERM
stops the ribosome cleanly, and the CLI reports refusals without a traceback."""

from __future__ import annotations

import io
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from ribosome.agent.audit import AuditLog
from ribosome.agent.runtime import Ribosome
from ribosome.cli import announce_mirror, main
from tests.conftest import PASSPHRASE, World

SRC = str(Path(__file__).resolve().parents[2] / "src")


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.mark.req("MIR-3")
def test_sign_in_link_goes_to_an_owner_only_file_not_to_service_output(tmp_path: Path) -> None:
    # TR-V1: under systemd the link went to the journal, which other administrators can read
    url = "http://127.0.0.1:8742/login?key=SECRETKEY123456"
    out = io.StringIO()  # a service's output: a pipe to the journal
    path = announce_mirror(url, tmp_path, out)
    assert "SECRETKEY123456" not in out.getvalue()
    assert str(path) in out.getvalue() and "127.0.0.1:8742" in out.getvalue()
    assert path.read_text(encoding="utf-8").strip() == url
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    terminal = _Terminal()  # the principal at a terminal is still shown the link
    announce_mirror(url, tmp_path, terminal)
    assert url in terminal.getvalue()


@pytest.mark.req("MIR-3", "AUD-2")
@pytest.mark.skipif(sys.platform == "win32",
                    reason="SIGTERM is how POSIX service managers stop a process")
def test_run_as_a_service_keeps_the_link_private_and_stops_on_sigterm(world: World) -> None:
    # TR-V1 and TR-V5, end to end with the real command
    world.clock.t = int(time.time())
    c = world.enrol("svc1")
    c.store.close()
    cfg = c.home / "config.toml"
    cfg.write_text(cfg.read_text(encoding="utf-8").replace("port = 8742", "port = 0"),
                   encoding="utf-8")
    login = c.home / "mirror-login.url"
    proc = subprocess.Popen(
        [sys.executable, "-m", "ribosome.cli", "run", "--home", str(c.home)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={**os.environ, "PYTHONPATH": SRC, "PYTHONUNBUFFERED": "1"})
    try:
        deadline = time.monotonic() + 60
        while not login.exists() and proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert login.exists(), "the ribosome did not start its Mirror"
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    assert proc.returncode == 0, err
    key = login.read_text(encoding="utf-8").strip().split("key=", 1)[1]
    assert key not in out and key not in err
    assert "sign-in link is in" in out and "stopped" in out
    assert stat.S_IMODE(login.stat().st_mode) == 0o600
    AuditLog.verify(c.home / "audit.jsonl")


@pytest.mark.req("GOV-8")
def test_an_operator_can_resume_a_halt_from_the_cli(world: World, tmp_path: Path) -> None:
    # TR-V7: the CLI could write and sign a halt order but not write a resume order
    import json

    from ribosome.governance.authority import make_halt, sign_halt
    from ribosome.schemas.governance import HaltScope
    from ribosome.signing import sign_object

    world.clock.t = int(time.time())  # the CLI dates the order with the system clock
    c = world.enrol("srv1")
    halt = sign_halt(make_halt(HaltScope(all=True), False, "drill", world.clock()),
                     world.keys.halt)
    world.plane.publish_order(halt)
    c.sync()
    assert c.state.halted
    body = tmp_path / "resume.json"
    assert main(["gov", "resume-body", "--halt-id", str(halt.body["halt_id"]),
                 "--out", str(body)]) == 0
    resume = sign_object("resume_order", json.loads(body.read_text(encoding="utf-8")),
                         world.keys.genome[:2])
    world.plane.publish_order(resume)
    c.sync()
    assert not c.state.halted


@pytest.mark.req("GOV-4")
def test_cli_reports_a_refusal_without_a_traceback(
        world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # TR-V6: an ineligible promotion printed a Python traceback
    import ribosome.cli as cli

    c = world.enrol("srv1")
    c.store.close()
    monkeypatch.setattr(cli, "_ribosome", lambda home: Ribosome(
        Path(home), clock=world.clock, transport=world.transport, check_host_busy=False))
    monkeypatch.setenv("RIBOSOME_PASSPHRASE", PASSPHRASE)
    rc = main(["principal", "promote", "--home", str(c.home), "--class", "logs.compress_old",
               "--rung", "3"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "PolicyError" in err and "exactly one rung" in err and "Traceback" not in err
