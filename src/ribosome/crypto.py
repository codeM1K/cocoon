"""Cryptographic primitives and canonical encoding (RIB-ICD-006 §2; CRY-1..CRY-4).

Only established primitives are used (CON-05): Ed25519, X25519, HKDF-SHA-256, AES-256-GCM,
SHA-256 and scrypt, all from the ``cryptography`` package.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from ribosome.errors import VerificationError

SIG_DOMAIN = b"RIBOSOME/1"
NONCE_BYTES = 12
KEY_BYTES = 32

# --------------------------------------------------------------------------- encoding


def b64u(data: bytes) -> str:
    """Base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    """Inverse of :func:`b64u`. Rejects non-canonical input."""
    if not isinstance(text, str):
        raise VerificationError("base64url value must be a string")
    pad = "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(text + pad)
    except (ValueError, TypeError) as exc:
        raise VerificationError("invalid base64url") from exc
    if b64u(raw) != text:
        raise VerificationError("non-canonical base64url")
    return raw


def _reject_floats(obj: Any) -> None:
    if isinstance(obj, float):
        raise ValueError("floating-point numbers are not allowed in canonical objects")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("object keys must be strings")
            _reject_floats(v)
    elif isinstance(obj, list | tuple):
        for v in obj:
            _reject_floats(v)


def canonical(obj: Any) -> bytes:
    """Canonical JSON: sorted keys, no whitespace, UTF-8, no floats, no NaN."""
    _reject_floats(obj)
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(obj: Any) -> str:
    """Hex SHA-256 of the canonical encoding (e.g. ``params_digest``)."""
    return sha256_hex(canonical(obj))


def kid_of(raw_public: bytes) -> str:
    """Key identifier: first 16 hex characters of SHA-256 of the raw public key."""
    return sha256_hex(raw_public)[:16]


def random_id(nbytes: int = 16) -> str:
    return os.urandom(nbytes).hex()


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def signature_input(kind: str, body: Any) -> bytes:
    """Domain-separated signing input: ``RIBOSOME/1 0x00 kind 0x00 canonical(body)``."""
    if not kind.isascii() or not kind:
        raise ValueError("kind must be non-empty ASCII")
    return SIG_DOMAIN + b"\x00" + kind.encode("ascii") + b"\x00" + canonical(body)


# --------------------------------------------------------------------------- Ed25519


class SigningKey:
    """Ed25519 private key."""

    def __init__(self, private: Ed25519PrivateKey) -> None:
        self._k = private

    @classmethod
    def generate(cls) -> SigningKey:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_raw(cls, raw: bytes) -> SigningKey:
        if len(raw) != KEY_BYTES:
            raise VerificationError("Ed25519 private key must be 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(raw))

    def raw(self) -> bytes:
        return self._k.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

    def public_raw(self) -> bytes:
        return self._k.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @property
    def kid(self) -> str:
        return kid_of(self.public_raw())

    def sign(self, data: bytes) -> bytes:
        return self._k.sign(data)


def ed25519_verify(public_raw: bytes, signature: bytes, data: bytes) -> bool:
    if len(public_raw) != KEY_BYTES or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, data)
    except (InvalidSignature, ValueError):
        return False
    return True


# --------------------------------------------------------------------------- X25519 + HKDF


class KxKey:
    """X25519 private key for end-to-end inference encryption (CRY-3)."""

    def __init__(self, private: X25519PrivateKey) -> None:
        self._k = private

    @classmethod
    def generate(cls) -> KxKey:
        return cls(X25519PrivateKey.generate())

    @classmethod
    def from_raw(cls, raw: bytes) -> KxKey:
        if len(raw) != KEY_BYTES:
            raise VerificationError("X25519 private key must be 32 bytes")
        return cls(X25519PrivateKey.from_private_bytes(raw))

    def raw(self) -> bytes:
        return self._k.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

    def public_raw(self) -> bytes:
        return self._k.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def exchange(self, peer_public_raw: bytes) -> bytes:
        if len(peer_public_raw) != KEY_BYTES:
            raise VerificationError("X25519 public key must be 32 bytes")
        shared = self._k.exchange(X25519PublicKey.from_public_bytes(peer_public_raw))
        if shared == b"\x00" * KEY_BYTES:
            raise VerificationError("degenerate X25519 shared secret")
        return shared


def hkdf(secret: bytes, salt: bytes, info: bytes, length: int = KEY_BYTES) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)


# --------------------------------------------------------------------------- AES-256-GCM


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """AES-256-GCM with a fresh random 96-bit nonce (CRY-2). Returns (nonce, ciphertext)."""
    if len(key) != KEY_BYTES:
        raise ValueError("AES-256-GCM key must be 32 bytes")
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    if len(key) != KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise VerificationError("bad key or nonce length")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise VerificationError("authentication tag mismatch") from exc


# --------------------------------------------------------------------------- scrypt (CRY-4)

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1


def passphrase_key(passphrase: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R,
                   p: int = SCRYPT_P) -> bytes:
    if not passphrase:
        raise ValueError("empty passphrase")
    return Scrypt(salt=salt, length=KEY_BYTES, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def seal_with_passphrase(data: bytes, passphrase: str, label: str) -> dict[str, Any]:
    """Encrypt ``data`` under a scrypt-derived key. ``label`` is bound as associated data."""
    salt = os.urandom(16)
    key = passphrase_key(passphrase, salt)
    nonce, ct = aead_encrypt(key, data, label.encode("utf-8"))
    return {
        "v": 1, "kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
        "salt": b64u(salt), "nonce": b64u(nonce), "ct": b64u(ct), "label": label,
    }


def open_with_passphrase(blob: dict[str, Any], passphrase: str, label: str) -> bytes:
    if blob.get("v") != 1 or blob.get("kdf") != "scrypt" or blob.get("label") != label:
        raise VerificationError("unsupported or mislabelled sealed blob")
    n, r, p = int(blob["n"]), int(blob["r"]), int(blob["p"])
    if n < 2**14 or r < 8 or p < 1:
        raise VerificationError("scrypt parameters below minimum")
    key = passphrase_key(passphrase, unb64u(blob["salt"]), n, r, p)
    try:
        return aead_decrypt(key, unb64u(blob["nonce"]), unb64u(blob["ct"]), label.encode("utf-8"))
    except VerificationError as exc:
        raise VerificationError("wrong passphrase or corrupted key file") from exc
