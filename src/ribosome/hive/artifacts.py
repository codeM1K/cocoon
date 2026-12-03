"""Content-addressed artifact store limited to the Genome allowlist (HIV-2)."""

from __future__ import annotations

import hashlib
import os
import re
import threading
from collections.abc import Callable
from pathlib import Path

from ribosome.errors import PolicyError, VerificationError
from ribosome.schemas.governance import Genome

_HEX = re.compile(r"^[0-9a-f]{64}$")


class ArtifactStore:
    def __init__(self, root: Path, genome: Callable[[], Genome | None]) -> None:
        self.root = root
        self.genome = genome
        self._lock = threading.Lock()
        root.mkdir(parents=True, exist_ok=True)

    def entry_size(self, sha: str) -> int | None:
        g = self.genome()
        if g is None or not _HEX.match(sha):
            return None
        for a in g.artifacts:
            if a.sha256 == sha:
                return a.size
        return None

    def allowed(self, sha: str) -> bool:
        return self.entry_size(sha) is not None

    def path(self, sha: str) -> Path:
        if not _HEX.match(sha):
            raise VerificationError("bad artifact hash")
        return self.root / sha

    def has(self, sha: str) -> bool:
        """True only for an allow-listed artifact whose content matches its hash."""
        if not self.allowed(sha):
            return False
        p = self.path(sha)
        return p.exists() and _file_sha256(p) == sha

    def available(self) -> list[str]:
        return sorted(p.name for p in self.root.iterdir()
                      if _HEX.match(p.name) and self.has(p.name))

    def add_file(self, src: Path) -> str:
        sha = _file_sha256(src)
        if not self.allowed(sha):
            raise PolicyError("artifact is not on the Genome allowlist (HIV-2)")
        dst = self.path(sha)
        tmp = dst.with_suffix(".tmp")
        with open(src, "rb") as fin, open(tmp, "wb") as fout:
            for block in iter(lambda: fin.read(1 << 20), b""):
                fout.write(block)
        os.replace(tmp, dst)
        return sha

    def read_chunk(self, sha: str, offset: int, length: int) -> tuple[bytes, int]:
        if not self.has(sha):
            raise PolicyError("artifact not available")
        p = self.path(sha)
        with open(p, "rb") as fh:
            fh.seek(offset)
            return fh.read(length), p.stat().st_size

    def write_chunk(self, sha: str, offset: int, data: bytes, total: int) -> bool:
        """Append a received chunk. Returns True when the artifact is complete and verified."""
        size = self.entry_size(sha)
        if size is None:
            raise PolicyError("artifact is not on the Genome allowlist (HIV-2)")
        if total != size or offset + len(data) > size:
            raise VerificationError("chunk inconsistent with the allow-listed size")
        part = self.root / (sha + ".part")
        with self._lock:
            current = part.stat().st_size if part.exists() else 0
            if offset != current:
                raise VerificationError("out-of-order chunk")
            with open(part, "ab") as fh:
                fh.write(data)
            if current + len(data) < size:
                return False
            if _file_sha256(part) != sha:
                part.unlink()
                raise VerificationError("artifact content does not match its hash")
            os.replace(part, self.path(sha))
            return True


def _file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()
