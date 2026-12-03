"""Action handlers. Only :class:`ribosome.agent.gateway.ActionGateway` constructs these (ACT-1).

A handler's ``execute`` returns an undo record, or ``None`` for side-effect-free kinds. If it
fails part-way it must restore what it changed before raising.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import secrets
import stat
import sys
from typing import Any

from ribosome.errors import PolicyError

MAX_FILES_PER_ACTION = 500
MAX_RESTORE_BYTES = 10 * 1024**3  # bound for undo records without a size


class Handler:
    """Base class. Subclasses declare ``action_class``."""

    action_class: str = ""

    def execute(self, params: dict[str, Any]) -> dict[str, Any] | None:
        raise NotImplementedError

    def undo(self, undo: dict[str, Any]) -> None:
        raise NotImplementedError


class NoteHandler(Handler):
    """report.note: the gateway stores the note itself; nothing to change on the host."""

    action_class = "report.note"

    def execute(self, params: dict[str, Any]) -> dict[str, Any] | None:
        return None

    def undo(self, undo: dict[str, Any]) -> None:
        return None


class ProposalOnlyHandler(Handler):
    """propose.* classes never execute; they exist so the gateway knows the class (ACT-7)."""

    def __init__(self, action_class: str) -> None:
        self.action_class = action_class

    def execute(self, params: dict[str, Any]) -> dict[str, Any] | None:
        raise PolicyError(f"{self.action_class} is a proposal-only class")

    def undo(self, undo: dict[str, Any]) -> None:
        return None


def _within(path: str, roots: list[str]) -> bool:
    real = os.path.realpath(path)
    for r in roots:
        root = os.path.realpath(r)
        if os.path.normcase(real) == os.path.normcase(root):
            return True
        if os.path.normcase(real).startswith(os.path.normcase(root.rstrip(os.sep) + os.sep)):
            return True
    return False


_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)
_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT (Windows symlinks and junctions)
# os.replace is never listed in os.supports_dir_fd, although it takes src_dir_fd and dst_dir_fd
# wherever os.rename does (both are renameat); testing it left this False on Linux
# (RIB-TR-014 TR-L1).
_USE_DIR_FD = (all(f in os.supports_dir_fd for f in (os.open, os.stat, os.unlink, os.rename,
                                                       os.utime))
               and all(f in os.supports_follow_symlinks for f in (os.stat, os.utime))
               and os.scandir in os.supports_fd)
_TMP_PREFIX = ".ribosome-"

if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                 wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                                 wintypes.HANDLE)
    _k32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _INVALID_HANDLE = ctypes.c_void_p(-1).value
    # FILE_LIST_DIRECTORY: sharing modes are enforced only against handles with data access
    _ACCESS = 0x1 | 0x80  # FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES
    _SHARE_READ_WRITE = 0x1 | 0x2  # no FILE_SHARE_DELETE: it cannot be renamed or deleted
    _OPEN_EXISTING = 3
    _BACKUP_SEMANTICS = 0x02000000  # required to open a directory
    _OPEN_REPARSE_POINT = 0x00200000  # open a link or junction itself, not its target

    def _pin_directory(path: str) -> int:
        """A descriptor for the directory entry itself. While it is open, neither the directory
        nor any directory above it can be renamed or deleted, so neither can be swapped."""
        h = _k32.CreateFileW(path, _ACCESS, _SHARE_READ_WRITE, None,
                             _OPEN_EXISTING, _BACKUP_SEMANTICS | _OPEN_REPARSE_POINT, None)
        if h is None or h == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return msvcrt.open_osfhandle(h, os.O_RDONLY)
        except OSError:
            _k32.CloseHandle(h)
            raise


def _is_plain_file(st: os.stat_result) -> bool:
    """A regular file with exactly one link that is not a reparse point (T17)."""
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        return False
    return not getattr(st, "st_file_attributes", 0) & _REPARSE_POINT


def _set_mode(fd: int, mode: int) -> None:
    """Give a file written by an action the permission bits of the one it replaces, without
    set-id bits, so that readers of the original can read the result (RIB-TR-015 TR-V4)."""
    if sys.platform != "win32":
        os.fchmod(fd, stat.S_IMODE(mode) & 0o777)


def _valid_name(name: str) -> bool:
    return (0 < len(name) <= 255 and name not in (".", "..") and not name.startswith(_TMP_PREFIX)
            and not any(c in name for c in ("/", "\\", "\x00", ":")))


class SafeDir:
    """File operations confined to one directory, never following links (RIB-SEC-007 T17).

    The directory itself must not be a link or junction: one put in place of a managed
    directory would otherwise pass the containment check, which compares resolved paths.
    On POSIX every operation is relative to a directory descriptor opened with ``O_NOFOLLOW``,
    so swapping the directory later does not redirect it. On Windows, where ``dir_fd`` is
    unavailable, the directory is held open without delete sharing, so it cannot be swapped
    while the operation runs, and each opened file is checked against the directory entry
    inspected before opening, so a swapped-in file link is detected.
    """

    def __init__(self, path: str) -> None:
        given = os.path.abspath(path)
        st = os.lstat(given)
        if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & _REPARSE_POINT:
            raise PolicyError("managed directory is a link or not a directory; configure the "
                              "real directory")
        self.path = os.path.realpath(given)
        self.fd: int | None = None  # operations are relative to it (POSIX)
        self._pin: int | None = None  # held only to stop the directory being swapped (Windows)
        try:
            if _USE_DIR_FD:
                self.fd = os.open(given, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW)
                fst = os.fstat(self.fd)
            elif sys.platform == "win32":
                self._pin = _pin_directory(given)
                fst = os.fstat(self._pin)
            else:  # pragma: no cover - no POSIX system without dir_fd is supported
                raise PolicyError("this platform cannot confine file operations to a directory")
        except OSError as exc:  # replaced by a link since the check above
            raise PolicyError("managed directory changed while opening it") from exc
        if ((fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
                or getattr(fst, "st_file_attributes", 0) & _REPARSE_POINT):
            self.close()
            raise PolicyError("managed directory changed while opening it")

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        if self._pin is not None:
            os.close(self._pin)
            self._pin = None

    def _p(self, name: str) -> str:
        return os.path.join(self.path, name)

    def names(self) -> list[str]:
        target: Any = self.fd if self.fd is not None else self.path
        with os.scandir(target) as it:
            return sorted(e.name for e in it)

    def lstat(self, name: str) -> os.stat_result:
        if self.fd is not None:
            return os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        return os.lstat(self._p(name))

    def exists(self, name: str) -> bool:
        try:
            self.lstat(name)
        except FileNotFoundError:
            return False
        return True

    def open_read(self, name: str, expected: os.stat_result) -> int:
        flags = os.O_RDONLY | _NOFOLLOW | _BINARY
        fd = (os.open(name, flags, dir_fd=self.fd) if self.fd is not None
              else os.open(self._p(name), flags))
        st = os.fstat(fd)
        if not _is_plain_file(st) or (st.st_dev, st.st_ino) != (expected.st_dev, expected.st_ino):
            os.close(fd)
            raise PolicyError(f"{name} changed or is a link; refusing to read it")
        return fd

    def create_temp(self) -> tuple[str, int]:
        """A new file with a random name, created exclusively (never an existing entry)."""
        name = _TMP_PREFIX + secrets.token_hex(12) + ".tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY
        fd = (os.open(name, flags, 0o600, dir_fd=self.fd) if self.fd is not None
              else os.open(self._p(name), flags, 0o600))
        return name, fd

    def replace(self, src: str, dst: str) -> None:
        """Rename within the directory; an existing ``dst`` entry is replaced, not followed."""
        if self.fd is not None:
            os.replace(src, dst, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        else:
            os.replace(self._p(src), self._p(dst))

    def unlink(self, name: str) -> None:
        if self.fd is not None:
            os.unlink(name, dir_fd=self.fd)
        else:
            os.unlink(self._p(name))

    def set_mtime(self, name: str, t: int) -> None:
        if self.fd is not None:
            os.utime(name, (t, t), dir_fd=self.fd, follow_symlinks=False)
        else:
            os.utime(self._p(name), (t, t))


class CompressOldLogsHandler(Handler):
    """logs.compress_old: gzip plain files older than N days in a managed directory.

    Reversible: the undo record holds each file's name, size, hash and modification time.
    Links, multiply-linked files and files that change while being read are skipped.
    """

    action_class = "logs.compress_old"

    def __init__(self, managed_dirs: list[str], now: Any) -> None:
        self.managed_dirs = list(managed_dirs)
        self.now = now

    def execute(self, params: dict[str, Any]) -> dict[str, Any] | None:
        directory = str(params["dir"])
        days = int(params["older_than_days"])
        if not _within(directory, self.managed_dirs):
            raise PolicyError("directory is not inside a managed directory")
        sd = SafeDir(directory)
        cutoff = int(self.now()) - days * 86_400
        done: list[dict[str, Any]] = []
        try:
            for name in sd.names():
                if len(done) >= MAX_FILES_PER_ACTION:
                    break
                if name.endswith(".gz") or not _valid_name(name):
                    continue
                st = sd.lstat(name)
                if not _is_plain_file(st) or st.st_mtime >= cutoff or st.st_size == 0:
                    continue
                if sd.exists(name + ".gz"):
                    continue
                item = self._compress_one(sd, name, st)
                if item is not None:
                    done.append(item)
        except Exception:
            try:
                self._restore(sd, done)
            finally:
                sd.close()
            raise
        sd.close()
        return {"dir": sd.path, "files": done}

    @staticmethod
    def _compress_one(sd: SafeDir, name: str, st: os.stat_result) -> dict[str, Any] | None:
        fd_in = sd.open_read(name, st)
        tmp, fd_out = sd.create_temp()
        _set_mode(fd_out, st.st_mode)
        h = hashlib.sha256()
        size = 0
        try:
            with os.fdopen(fd_in, "rb") as fin, os.fdopen(fd_out, "wb") as raw, \
                    gzip.GzipFile(filename=name, mode="wb", fileobj=raw,
                                  mtime=int(st.st_mtime)) as gz:
                for block in iter(lambda: fin.read(1 << 20), b""):
                    h.update(block)
                    size += len(block)
                    gz.write(block)
            now_st = sd.lstat(name)
            if (now_st.st_ino, now_st.st_size, now_st.st_mtime_ns) != \
                    (st.st_ino, st.st_size, st.st_mtime_ns) or size != st.st_size:
                sd.unlink(tmp)  # changed while being read: leave it alone
                return None
            sd.replace(tmp, name + ".gz")
        except BaseException:
            if sd.exists(tmp):
                sd.unlink(tmp)
            raise
        sd.set_mtime(name + ".gz", int(st.st_mtime))
        sd.unlink(name)
        return {"name": name, "sha256": h.hexdigest(), "size": size, "mtime": int(st.st_mtime),
                "mode": stat.S_IMODE(st.st_mode) & 0o777}

    def undo(self, undo: dict[str, Any]) -> None:
        directory = str(undo["dir"])
        if not _within(directory, self.managed_dirs):
            raise PolicyError("undo directory is not inside a managed directory")
        sd = SafeDir(directory)
        try:
            self._restore(sd, list(undo["files"]))
        finally:
            sd.close()

    @staticmethod
    def _restore(sd: SafeDir, files: list[dict[str, Any]]) -> None:
        for item in reversed(files):
            name = str(item["name"])
            if not _valid_name(name):
                raise PolicyError("invalid file name in undo record")
            gzname = name + ".gz"
            if sd.exists(name) or not sd.exists(gzname):
                continue
            st = sd.lstat(gzname)
            if not _is_plain_file(st):
                raise PolicyError(f"{gzname} is a link or not a plain file; refusing to restore")
            limit = int(item.get("size", MAX_RESTORE_BYTES))
            fd_in = sd.open_read(gzname, st)
            tmp, fd_out = sd.create_temp()
            _set_mode(fd_out, int(item.get("mode", st.st_mode)))
            h = hashlib.sha256()
            written = 0
            try:
                with os.fdopen(fd_in, "rb") as raw, gzip.GzipFile(fileobj=raw, mode="rb") as gz, \
                        os.fdopen(fd_out, "wb") as fout:
                    for block in iter(lambda: gz.read(1 << 20), b""):
                        written += len(block)
                        if written > limit:
                            raise PolicyError(f"{gzname} expands beyond its recorded size")
                        h.update(block)
                        fout.write(block)
                if h.hexdigest() != item["sha256"]:
                    raise PolicyError(f"restored content of {name} does not match its hash")
                sd.replace(tmp, name)
            except BaseException:
                if sd.exists(tmp):
                    sd.unlink(tmp)
                raise
            sd.set_mtime(name, int(item["mtime"]))
            sd.unlink(gzname)
