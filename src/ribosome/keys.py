"""Protection of local secrets at rest (PRV-1, CRY-4).

* Windows: DPAPI (``CryptProtectData``, current-user scope) with application entropy.
* POSIX: the file is created with mode 0600 and refused if group or others can read it.

The principal key is additionally sealed under a scrypt-derived key from the principal's
passphrase, so that the ribosome process cannot use it without the principal.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

from ribosome.crypto import (
    KxKey,
    SigningKey,
    b64u,
    open_with_passphrase,
    seal_with_passphrase,
    unb64u,
)
from ribosome.errors import VerificationError

_ENTROPY = b"ribosome/keyprotect/v1"


class KeyProtector:
    """Wraps secrets with the strongest local facility available."""

    name: str

    def protect(self, data: bytes) -> bytes:
        raise NotImplementedError

    def unprotect(self, blob: bytes) -> bytes:
        raise NotImplementedError


class FileModeProtector(KeyProtector):
    """POSIX: confidentiality comes from owner-only file permissions (checked on read)."""

    name = "file"

    def protect(self, data: bytes) -> bytes:
        return data

    def unprotect(self, blob: bytes) -> bytes:
        return blob


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _CRYPTPROTECT_UI_FORBIDDEN = 0x1

    def _blob_in(data: bytes) -> tuple[_DataBlob, Any]:
        buf = ctypes.create_string_buffer(data, len(data))
        return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    def _blob_out(blob: _DataBlob) -> bytes:
        try:
            return ctypes.string_at(blob.pbData, blob.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(blob.pbData)

    class DpapiProtector(KeyProtector):
        """Windows DPAPI, current-user scope."""

        name = "dpapi"

        def protect(self, data: bytes) -> bytes:
            data_in, _b1 = _blob_in(data)
            ent, _b2 = _blob_in(_ENTROPY)
            out = _DataBlob()
            ok = ctypes.windll.crypt32.CryptProtectData(
                ctypes.byref(data_in), None, ctypes.byref(ent), None, None,
                _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out),
            )
            if not ok:
                raise OSError("CryptProtectData failed")
            return _blob_out(out)

        def unprotect(self, blob: bytes) -> bytes:
            data_in, _b1 = _blob_in(blob)
            ent, _b2 = _blob_in(_ENTROPY)
            out = _DataBlob()
            ok = ctypes.windll.crypt32.CryptUnprotectData(
                ctypes.byref(data_in), None, ctypes.byref(ent), None, None,
                _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out),
            )
            if not ok:
                raise VerificationError("CryptUnprotectData failed (wrong user or corrupted)")
            return _blob_out(out)


def default_protector() -> KeyProtector:
    if sys.platform == "win32":
        return DpapiProtector()
    return FileModeProtector()


def _protector_by_name(name: str) -> KeyProtector:
    if name == "file":
        return FileModeProtector()
    if name == "dpapi" and sys.platform == "win32":
        return DpapiProtector()
    raise VerificationError(f"key protector {name!r} not available on this platform")


def write_private(path: Path, payload: bytes) -> None:
    """Write a file only its owner can read or write (0600 on POSIX), replacing it atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    if sys.platform != "win32":
        os.chmod(path, 0o600)


def _check_private(path: Path) -> None:
    if sys.platform == "win32":
        return
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise VerificationError(f"{path} is readable by group or others; refusing to use it")


def write_secret(path: Path, data: bytes, protector: KeyProtector | None = None) -> None:
    """Write a secret wrapped by the platform protector (PRV-1)."""
    prot = protector or default_protector()
    doc = {"v": 1, "protector": prot.name, "data": b64u(prot.protect(data))}
    write_private(path, json.dumps(doc).encode("utf-8"))


def read_secret(path: Path) -> bytes:
    _check_private(path)
    doc = json.loads(path.read_bytes())
    if doc.get("v") != 1:
        raise VerificationError("unsupported secret file version")
    return _protector_by_name(str(doc["protector"])).unprotect(unb64u(str(doc["data"])))


def destroy(path: Path) -> None:
    """Overwrite then unlink. Overwriting is best effort; crypto-shredding is the real measure."""
    if not path.exists():
        return
    size = path.stat().st_size
    try:
        with open(path, "r+b") as fh:
            fh.write(os.urandom(max(size, 1)))
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    path.unlink(missing_ok=True)


def save_signing_key(path: Path, key: SigningKey) -> None:
    write_secret(path, key.raw())


def load_signing_key(path: Path) -> SigningKey:
    return SigningKey.from_raw(read_secret(path))


def save_kx_key(path: Path, key: KxKey) -> None:
    write_secret(path, key.raw())


def load_kx_key(path: Path) -> KxKey:
    return KxKey.from_raw(read_secret(path))


# --------------------------------------------------------------------------- passphrase keys

PRINCIPAL_LABEL = "ribosome/principal-key/v1"
ANCHOR_KEY_LABEL = "ribosome/anchor-key/v1"


def save_sealed_key(path: Path, key: SigningKey, passphrase: str, label: str) -> None:
    """Seal an Ed25519 key under a passphrase (CRY-4) and write it owner-only."""
    blob = seal_with_passphrase(key.raw(), passphrase, label)
    blob["kid"] = key.kid
    blob["pub"] = b64u(key.public_raw())
    write_private(path, json.dumps(blob, indent=2).encode("utf-8"))


def load_sealed_key(path: Path, passphrase: str, label: str) -> SigningKey:
    _check_private(path)
    blob = json.loads(path.read_bytes())
    key = SigningKey.from_raw(open_with_passphrase(blob, passphrase, label))
    if key.kid != blob.get("kid"):
        raise VerificationError("sealed key does not match its recorded key id")
    return key


def sealed_key_public(path: Path) -> tuple[str, str]:
    """(kid, pub) of a sealed key file without unsealing it."""
    blob = json.loads(path.read_bytes())
    return str(blob["kid"]), str(blob["pub"])
