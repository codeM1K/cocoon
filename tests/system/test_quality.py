"""Quality requirements of RIB-QR-009 that need their own tests."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from ribosome.agent.intents import ActionRequest
from ribosome.provenance import PV, Provenance
from tests.conftest import World, make_old_logs

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.req("QR-01")
def test_every_test_verified_requirement_is_covered() -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import trace as rtm  # tools/trace.py
    finally:
        sys.path.pop(0)
    reqs = rtm.requirements()
    marks = rtm.test_markers()
    missing = [r for r, (m, _) in reqs.items() if "T" in m and not marks.get(r)]
    unknown = sorted(set(marks) - set(reqs))
    assert missing == [] and unknown == []


@pytest.mark.req("QR-03")
def test_idle_memory_footprint(tmp_path: Path) -> None:
    code = (
        "import sys, psutil\n"
        f"sys.path[:0] = [{str(ROOT / 'src')!r}, {str(ROOT)!r}]\n"
        "from pathlib import Path\n"
        "from tests.conftest import World\n"
        f"w = World(Path({str(tmp_path)!r}))\n"
        "c = w.enrol('srv1')\n"
        "w.grant(c, {'source_id': 'sys', 'kind': 'system', 'location': 'h', 'tier': 'S0'})\n"
        "for _ in range(3):\n"
        "    c.sync(); c.cycle()\n"
        "print(psutil.Process().memory_info().rss // (1024 * 1024))\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         timeout=120, check=False)
    assert out.returncode == 0, out.stderr
    assert int(out.stdout.strip().splitlines()[-1]) <= 200


@pytest.mark.req("QR-14")
def test_platform_paths_exist() -> None:
    from ribosome.keys import default_protector

    assert sys.platform in ("win32", "linux", "darwin")
    expected = "dpapi" if sys.platform == "win32" else "file"
    assert default_protector().name == expected
    # Linux-specific verification (systemd discovery, RLIMIT_AS) runs in the pilot VM.


@pytest.mark.req("QR-15")
def test_tampered_authority_state_fails_safe(world: World) -> None:
    logs = world.tmp / "logs"
    make_old_logs(logs, world.clock)
    c = world.enrol("srv1", managed_dirs=[str(logs)])
    world.promote_to(c, "logs.compress_old", 4)
    req = ActionRequest("logs.compress_old", "execute",
                        {"dir": PV(str(logs), Provenance.TRUSTED),
                         "older_than_days": PV(14, Provenance.TRUSTED)}, 900, "", "x", 0)
    db = c.store._db
    # corrupt the stored grants: rungs fall to 0
    db.execute("UPDATE kv SET ct = X'00' WHERE key = 'grants'")
    assert c.state.effective_rung("logs.compress_old") == 0
    assert c.gateway.submit(req).status == "rejected"
    c.sync()  # fresh grants restore the earned rung
    assert c.state.effective_rung("logs.compress_old") == 4
    # corrupt the stored Genome: no class is known, nothing executes
    db.execute("UPDATE kv SET ct = X'00' WHERE key = 'genome'")
    assert c.state.held_genome() is None
    assert c.gateway.submit(req).reason == "unknown_action_class"
    c.sync()
    # a tampered pause record counts as paused, a tampered halt record as halted
    c.state.set_paused(False)
    db.execute("UPDATE kv SET ct = X'00' WHERE key = 'paused'")
    assert c.state.paused and c.gateway.submit(req).reason == "halted_or_paused"
    c.state.set_paused(False)
    c.store.kv_set("halts_active", {})
    db.execute("UPDATE kv SET ct = X'00' WHERE key = 'halts_active'")
    assert c.state.halted and c.stage() == "APOPTOSIS"
    assert not any(p.suffix == ".gz" for p in logs.iterdir())
