"""Sensors. They collect only what a granted source allows and wrap content as untrusted.

Requirements: DSC-1, SEE-1, SEE-5 (per-file never check), SEE-9 (endpoint fact limits).
Subprocesses use argument lists, never a shell.
"""

from __future__ import annotations

import email
import email.policy
import os
import platform
import re
import socket
import stat
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from ribosome.agent.sight import EffectiveSource, is_never
from ribosome.agent.store import LocalStore
from ribosome.crypto import sha256_hex
from ribosome.errors import SourceError
from ribosome.provenance import UntrustedContent
from ribosome.schemas.common import TIER_RANK

MAX_TEXT = 8192
MAX_LOG_BYTES_PER_CYCLE = 1024 * 1024
MAX_ITEMS_PER_CYCLE = 500


@dataclass
class RawObservation:
    """What a sensor saw. ``system`` is SYSTEM provenance, ``derived`` DERIVED, ``untrusted``
    is content that only the reader may open."""

    source_id: str
    kind: str
    tier: str
    observed_at: int
    key: str
    system: dict[str, Any] = field(default_factory=dict)
    derived: dict[str, Any] = field(default_factory=dict)
    untrusted: dict[str, UntrustedContent] = field(default_factory=dict)


# --------------------------------------------------------------------------- S0 system


class SystemProbe(Protocol):
    def node(self) -> dict[str, Any]: ...
    def services(self) -> list[dict[str, Any]]: ...
    def listens(self) -> list[dict[str, Any]]: ...
    def flows(self) -> list[dict[str, Any]]: ...


class PsutilProbe:
    """Real host probe. Errors from restricted process information degrade to 'unknown'."""

    def __init__(self, host_kind: str) -> None:
        self.host_kind = host_kind

    @staticmethod
    def _proc_name(pid: int | None) -> str:
        import psutil

        if not pid:
            return "unknown"
        try:
            return str(psutil.Process(pid).name())[:128] or "unknown"
        except (psutil.Error, OSError):
            return "unknown"

    def node(self) -> dict[str, Any]:
        import psutil

        addrs: list[str] = []
        for infos in psutil.net_if_addrs().values():
            for a in infos:
                if a.family in (socket.AF_INET, socket.AF_INET6):
                    ip = a.address.split("%")[0]
                    if not ip.startswith(("127.", "::1", "fe80")):
                        addrs.append(ip)
        return {
            "hostname": socket.gethostname()[:128] or "unknown",
            "os": platform.system()[:128] or "unknown",
            "os_version": platform.release()[:128],
            "cpu_count": int(psutil.cpu_count() or 0),
            "memory_mb": int(psutil.virtual_memory().total // (1024 * 1024)),
            "host_kind": self.host_kind,
            "addresses": sorted(set(addrs))[:64],
        }

    def services(self) -> list[dict[str, Any]]:
        if os.name == "nt":
            import psutil

            out = []
            try:
                for s in psutil.win_service_iter():
                    try:
                        if s.status() == "running":
                            out.append({"name": s.name()[:128], "status": "running"})
                    except (psutil.Error, OSError):
                        continue
            except (psutil.Error, OSError):
                return []
            return out[:1000]
        try:
            res = subprocess.run(
                ["systemctl", "list-units", "--type=service", "--state=running",
                 "--no-legend", "--plain"],
                capture_output=True, text=True, timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return []
        names = [ln.split()[0] for ln in res.stdout.splitlines() if ln.strip()]
        return [{"name": n[:128], "status": "running"} for n in names[:1000]]

    def _conns(self) -> list[Any]:
        import psutil

        try:
            return list(psutil.net_connections(kind="inet"))
        except (psutil.Error, OSError):
            return []

    def listens(self) -> list[dict[str, Any]]:
        import psutil

        seen: dict[tuple[str, int], dict[str, Any]] = {}
        for c in self._conns():
            proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
            if proto == "tcp" and c.status != psutil.CONN_LISTEN:
                continue
            if not c.laddr:
                continue
            key = (proto, int(c.laddr.port))
            seen.setdefault(key, {"proto": proto, "address": str(c.laddr.ip)[:64],
                                  "port": int(c.laddr.port), "process": self._proc_name(c.pid)})
        return list(seen.values())[:1000]

    def flows(self) -> list[dict[str, Any]]:
        import psutil

        counts: Counter[tuple[str, str, int, str]] = Counter()
        for c in self._conns():
            if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
                continue
            ip = str(c.raddr.ip)
            if ip.startswith(("127.", "::1")):
                continue
            proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
            counts[(self._proc_name(c.pid), ip[:64], int(c.raddr.port), proto)] += 1
        return [{"process": p, "remote_addr": a, "remote_port": port, "proto": pr, "count": n}
                for (p, a, port, pr), n in counts.most_common(500)]


class SystemSensor:
    """DSC-1: node, service, listen and flow facts. Endpoints never publish flows (SEE-9)."""

    def __init__(self, probe: SystemProbe, host_kind: str) -> None:
        self.probe = probe
        self.host_kind = host_kind

    def collect(self) -> tuple[list[tuple[str, dict[str, Any]]], list[dict[str, Any]]]:
        """Returns (publishable facts as (kind, data), local-only flows)."""
        facts: list[tuple[str, dict[str, Any]]] = [("node", self.probe.node())]
        facts += [("service", s) for s in self.probe.services()]
        facts += [("listen", s) for s in self.probe.listens()]
        flows = self.probe.flows()
        if self.host_kind != "endpoint":
            facts += [("flow", f) for f in flows]
        return facts, flows


# --------------------------------------------------------------------------- managed dirs


def managed_dir_stats(directory: str, older_than_days: int, now: int) -> dict[str, int]:
    """SYSTEM-level statistics of a managed directory (counts and sizes only, no names)."""
    p = Path(directory)
    stats = {"files": 0, "bytes": 0, "old_files": 0, "old_bytes": 0}
    if not p.is_dir():
        return stats
    cutoff = now - older_than_days * 86_400
    for entry in os.scandir(p):
        if not entry.is_file(follow_symlinks=False):
            continue
        st = entry.stat(follow_symlinks=False)
        stats["files"] += 1
        stats["bytes"] += st.st_size
        if not entry.name.endswith(".gz") and st.st_mtime < cutoff and st.st_size > 0:
            stats["old_files"] += 1
            stats["old_bytes"] += st.st_size
    return stats


# --------------------------------------------------------------------------- git (S1, S2)

# Records start with NUL + SOH and fields are NUL-separated. Commit subjects, author names and
# ref names cannot contain NUL, so no content can forge a record boundary.
_SEP_REC, _SEP_FIELD = "\x00\x01", "\x00"
_SHA = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


def _plain_file(st: os.stat_result) -> bool:
    """Regular, singly linked, not a reparse point (symlink or junction on Windows)."""
    return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1
            and not getattr(st, "st_file_attributes", 0) & 0x400)


def _decimal(text: str) -> int:
    return int(text) if text.isascii() and text.isdecimal() and len(text) <= 12 else 0


class GitSensor:
    """Commit metadata at S1; commit bodies and diffs as untrusted content at S2."""

    def __init__(self, src: EffectiveSource, store: LocalStore) -> None:
        self.src = src
        self.store = store

    # A repository's own configuration can name commands that git runs while reading it
    # (diff and text-conversion drivers, signature checks, the file-system monitor). The ribosome
    # reads repositories whose configuration it does not control, so these are switched off for
    # every call (RIB-TR-015 TR-V3). Git's own refusal of repositories owned by another account
    # is kept: trusting one is the administrator's decision (safe.directory).
    _HARDENING = ("-c", "core.quotepath=false", "-c", "core.fsmonitor=false",
                  "-c", "log.showSignature=false")
    _NO_DRIVERS = ("--no-ext-diff", "--no-textconv")

    def _git(self, *args: str) -> str:
        res = subprocess.run(
            ["git", *self._HARDENING, "-C", self.src.source.location, *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
            check=False, env={**os.environ, "LANGUAGE": "C"})  # untranslated messages
        if res.returncode != 0:
            err = res.stderr.lower()
            if "does not have any commits" in err:
                return ""  # an empty repository is readable, just empty
            raise SourceError(
                "untrusted_owner" if "dubious ownership" in err else
                "permission_denied" if "permission denied" in err else
                "not_a_repository" if "not a git repository" in err else "git_failed")
        return res.stdout

    def collect(self, now: int) -> list[RawObservation]:
        if TIER_RANK[self.src.tier] < TIER_RANK["S1"]:
            return []
        state_key = f"git_seen:{self.src.source.source_id}"
        seen: list[str] = self.store.kv_get(state_key, [])
        fmt = "%x00%x01%H%x00%at%x00%an%x00%D%x00%s%x00"
        out = self._git("log", *self._NO_DRIVERS, "-n", "200", f"--format={fmt}", "--numstat")
        obs: list[RawObservation] = []
        new_seen = list(seen)
        for rec in out.split(_SEP_REC):
            parts = rec.split(_SEP_FIELD, 5)
            if len(parts) != 6:
                continue
            sha, at, author, refs, subject, rest = parts
            if not _SHA.match(sha) or sha in seen:
                continue
            files = ins = dels = 0
            for ln in rest.splitlines():
                cols = ln.split("\t")
                if len(cols) == 3:
                    files += 1
                    ins += _decimal(cols[0])
                    dels += _decimal(cols[1])
            o = RawObservation(
                source_id=self.src.source.source_id, kind="commit", tier=self.src.tier,
                observed_at=now, key=sha,
                derived={"sha": sha, "authored_at": _decimal(at),
                         "files_changed": files, "insertions": ins, "deletions": dels,
                         "author_hash": sha256_hex(author.encode("utf-8"))[:16]},
                untrusted={
                    "subject": UntrustedContent(subject[:MAX_TEXT], self.src.source.source_id,
                                                self.src.tier),
                    "refs": UntrustedContent(refs[:512], self.src.source.source_id,
                                             self.src.tier)},
            )
            if TIER_RANK[self.src.tier] >= TIER_RANK["S2"]:
                body = self._git("show", *self._NO_DRIVERS, "--format=%B", "--stat", "--patch",
                                 sha)
                o.untrusted["content"] = UntrustedContent(body[:MAX_TEXT],
                                                          self.src.source.source_id, self.src.tier)
            obs.append(o)
            new_seen.append(sha)
            if len(obs) >= MAX_ITEMS_PER_CYCLE:
                break
        self.store.kv_set(state_key, new_seen[-5000:])
        return obs


# --------------------------------------------------------------------------- log files (S2)


class LogSensor:
    """New lines appended to a declared log file since the last cycle."""

    def __init__(self, src: EffectiveSource, store: LocalStore) -> None:
        self.src = src
        self.store = store

    def collect(self, now: int) -> list[RawObservation]:
        if TIER_RANK[self.src.tier] < TIER_RANK["S2"]:
            return []  # log lines are content
        path = Path(self.src.source.location)
        try:
            lst = os.lstat(path)
        except FileNotFoundError as exc:
            raise SourceError("missing") from exc
        if not _plain_file(lst):  # a link or multiply-linked file could point anywhere (SEE-5)
            raise SourceError("not_a_plain_file")
        key = f"log_offset:{self.src.source.source_id}"
        state = self.store.kv_get(key, {"offset": 0, "size": 0})
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not _plain_file(st) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
                return []
            size = st.st_size
            offset = int(state["offset"]) if size >= int(state["size"]) else 0  # rotated
            fh.seek(offset)
            data = fh.read(MAX_LOG_BYTES_PER_CYCLE)
        obs: list[RawObservation] = []
        last_nl = data.rfind(b"\n")
        if last_nl < 0:
            return []
        chunk = data[: last_nl + 1]
        for n, raw in enumerate(chunk.splitlines()):
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            obs.append(RawObservation(
                source_id=self.src.source.source_id, kind="log_event", tier=self.src.tier,
                observed_at=now, key=f"{offset}:{n}",
                derived={"profile": self.src.source.profile or "text"},
                untrusted={"line": UntrustedContent(line[:MAX_TEXT], self.src.source.source_id,
                                                    self.src.tier)},
            ))
            if len(obs) >= MAX_ITEMS_PER_CYCLE:
                break
        self.store.kv_set(key, {"offset": offset + len(chunk), "size": size})
        return obs


# --------------------------------------------------------------------------- maildir (S3)


class MaildirSensor:
    """``.eml`` files in a declared folder (non-recursive)."""

    def __init__(self, src: EffectiveSource, store: LocalStore, never: tuple[str, ...]) -> None:
        self.src = src
        self.store = store
        self.never = never
        self.unreadable = 0

    def collect(self, now: int) -> list[RawObservation]:
        if TIER_RANK[self.src.tier] < TIER_RANK["S3"]:
            return []
        folder = Path(self.src.source.location)
        if not folder.is_dir():
            return []
        key = f"mail_seen:{self.src.source.source_id}"
        seen: list[str] = self.store.kv_get(key, [])
        obs: list[RawObservation] = []
        for entry in sorted(os.scandir(folder), key=lambda e: e.name):
            if not entry.name.endswith(".eml") or not entry.is_file(follow_symlinks=False):
                continue
            # os.lstat, not DirEntry.stat: the latter reports no link count on Windows
            if is_never(entry.path, self.never) or not _plain_file(os.lstat(entry.path)):
                continue
            ident = sha256_hex(entry.name.encode("utf-8"))[:32]
            if ident in seen:
                continue
            seen.append(ident)
            try:
                raw = Path(entry.path).read_bytes()[: 4 * MAX_TEXT]
                msg = email.message_from_bytes(raw, policy=email.policy.default)
                body = msg.get_body(preferencelist=("plain",)) if msg.is_multipart() else msg
                text = body.get_content() if body is not None else ""
                subject_text = str(msg.get("Subject", ""))
                sender = str(msg.get("From", ""))
            except Exception:  # malformed mail is content, not a reason to stop
                self.unreadable += 1
                continue
            sid, tier = self.src.source.source_id, self.src.tier
            obs.append(RawObservation(
                source_id=sid, kind="mail", tier=tier, observed_at=now, key=ident,
                derived={"from_hash": sha256_hex(sender.encode())[:16]},
                untrusted={
                    "subject": UntrustedContent(subject_text[:512], sid, tier),
                    "body": UntrustedContent(str(text)[:MAX_TEXT], sid, tier),
                },
            ))
            if len(obs) >= MAX_ITEMS_PER_CYCLE:
                break
        self.store.kv_set(key, seen[-5000:])
        return obs
