"""POSIX checks beyond the test suite (RIB-TR-014): run as a non-root user from the repository
root on the Linux host or container under test, e.g. with ``tools/linux-test.Containerfile``.

Prints one JSON object; every value marked BAD is a failure, and the exit status is 1 if any is.

* HOST-1: ``RLIMIT_AS`` is applied and stops an allocation above it; priority is lowered.
* T17 (ACT-4, ACT-9): file operations are relative to a directory descriptor; a file swapped
  for a link is refused; a directory swapped for a link after opening is not followed; a
  managed directory that is a link is refused.
* SEE: the system sensor's probe lists running systemd services, listeners and the node.
* PRV-1: secrets are written owner-only and refused when group or others can read them.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ribosome.agent import actions
from ribosome.agent.sensors import PsutilProbe, SystemSensor
from ribosome.errors import PolicyError, VerificationError
from ribosome.keys import default_protector, read_secret, write_secret

LIMIT_CHILD = (
    "import os, sys; sys.path.insert(0, 'src')\n"
    "from ribosome.agent.resources import apply_limits\n"
    "r = apply_limits(256)\n"
    "print('applied' if r.memory_limit_applied else 'NOT APPLIED (BAD)')\n"
    "print('nice', os.nice(0))\n"
    "try:\n"
    "    b = bytearray(400 * 1024 * 1024)\n"
    "    print('ALLOCATED 400 MB UNDER A 256 MB LIMIT (BAD)')\n"
    "except MemoryError:\n"
    "    print('400 MB allocation refused')\n"
)


def check_limits() -> list[str]:
    out = subprocess.run([sys.executable, "-c", LIMIT_CHILD], capture_output=True, text=True,
                         timeout=60, check=False, cwd=Path(__file__).resolve().parents[1])
    return out.stdout.strip().splitlines() + out.stderr.strip().splitlines()[-2:]


def check_links() -> dict[str, Any]:
    r: dict[str, Any] = {"descriptor_relative": actions._USE_DIR_FD or "NO (BAD)"}
    with tempfile.TemporaryDirectory() as d:
        managed = Path(d) / "managed"
        managed.mkdir()
        (managed / "a.log").write_text("x", encoding="utf-8")
        sd = actions.SafeDir(str(managed))
        try:
            st = sd.lstat("a.log")
            os.unlink(managed / "a.log")
            os.symlink("/etc/passwd", managed / "a.log")
            try:
                os.close(sd.open_read("a.log", st))
                r["file_swapped_for_link"] = "READ (BAD)"
            except (OSError, PolicyError) as exc:
                r["file_swapped_for_link"] = f"refused ({type(exc).__name__})"
            os.rename(managed, Path(d) / "moved")
            os.symlink("/etc", managed)
            names = sd.names()
            r["directory_swapped_for_link"] = ("operations stay on the opened directory"
                                               if names == ["a.log"]
                                               else f"FOLLOWED THE LINK (BAD): {names[:3]}")
        finally:
            sd.close()
        try:
            actions.SafeDir(str(managed)).close()
            r["managed_directory_is_link"] = "OPENED (BAD)"
        except PolicyError:
            r["managed_directory_is_link"] = "refused"
    return r


def check_probe() -> dict[str, Any]:
    probe = PsutilProbe("server")
    services = [s["name"] for s in probe.services()]
    entities, flows = SystemSensor(probe, "server").collect()
    return {"node": {k: probe.node()[k] for k in ("os", "os_version", "cpu_count")},
            "running_services": services, "listeners": len(probe.listens()),
            "sensor_entities": len(entities), "sensor_flows": len(flows)}


def check_keys() -> dict[str, Any]:
    r: dict[str, Any] = {"protector": default_protector().name}
    with tempfile.TemporaryDirectory() as d:
        k = Path(d) / "k.json"
        write_secret(k, b"secret")
        mode = stat.S_IMODE(k.stat().st_mode)
        r["mode"] = oct(mode) if mode == 0o600 else f"{oct(mode)} (BAD)"
        r["round_trip"] = read_secret(k) == b"secret" or "FAILED (BAD)"
        os.chmod(k, 0o644)
        try:
            read_secret(k)
            r["group_readable"] = "READ (BAD)"
        except VerificationError:
            r["group_readable"] = "refused"
    return r


def main() -> int:
    getuid = getattr(os, "getuid", None)
    if getuid is None:
        print("POSIX only")
        return 2
    result = {"python": sys.version.split()[0], "uid": getuid(),
              "memory_limit": check_limits(), "links": check_links(),
              "system_probe": check_probe(), "keys": check_keys()}
    text = json.dumps(result, indent=1)
    print(text)
    return 1 if "BAD" in text or result["uid"] == 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
