"""REP-1 against a real ArchiMate tool: Archi validates the export against the Open Group schemas
and imports it, views included. Skipped where Archi is not installed (set ARCHI_HOME to point at
an installation)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from tests.conftest import sample_arch_model


def _archi() -> tuple[str, Path, Path] | None:
    """(java, launcher jar, install dir) of an Archi installation, if one is found."""
    candidates = [os.environ.get("ARCHI_HOME", ""), r"C:\Program Files\Archi", "/opt/Archi",
                  "/usr/share/archi", str(Path.home() / "Archi")]
    for c in filter(None, candidates):
        home = Path(c)
        launchers = sorted((home / "plugins").glob("org.eclipse.equinox.launcher_*.jar"))
        if not launchers:
            continue
        bundled = home / "jre" / "bin" / ("java.exe" if sys.platform == "win32" else "java")
        java = str(bundled) if bundled.exists() else shutil.which("java")
        if java:
            return java, launchers[-1], home
    return None


ARCHI = _archi()


@pytest.mark.req("REP-1")
@pytest.mark.skipif(ARCHI is None, reason="Archi is not installed")
def test_archi_validates_and_imports_export(tmp_path: Path) -> None:
    assert ARCHI is not None
    java, launcher, home = ARCHI
    src = tmp_path / "baseline.xml"
    src.write_text(sample_arch_model().to_xml(), encoding="utf-8")
    out = tmp_path / "baseline.archimate"
    # a private workspace, so a running Archi and the user's profile are not touched
    proc = subprocess.run(
        [java, "-Dfile.encoding=UTF-8", "--add-modules=ALL-SYSTEM",
         f"-Dosgi.instance.area={tmp_path / 'ws'}",
         f"-Dosgi.configuration.area={tmp_path / 'cfg'}",
         f"-Ddata.location={tmp_path / 'data'}",
         "-jar", str(launcher), "-application", "com.archimatetool.commandline.app",
         "-consoleLog", "-nosplash", "--xmlexchange.import", str(src), "--saveModel", str(out)],
        cwd=home, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=300, check=False)
    log = proc.stdout + proc.stderr
    assert "Validated!" in log, log
    assert "XML Imported!" in log, log
    assert proc.returncode == 0, log
    root = ET.parse(out).getroot()
    xsi = "{http://www.w3.org/2001/XMLSchema-instance}type"
    diagrams = [e for e in root.iter() if e.get(xsi) == "archimate:ArchimateDiagramModel"]
    assert sorted(d.get("name") or "" for d in diagrams) == [
        "Baseline overview", "Host app1", "Host db1", "Host ws1"]
