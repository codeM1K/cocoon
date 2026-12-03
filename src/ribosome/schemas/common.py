"""Common schema types (RIB-ICD-006 §2, §4)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ribosome.crypto import KEY_BYTES, b64u, kid_of, unb64u
from ribosome.errors import VerificationError

Tier = Literal["S0", "S1", "S2", "S3"]
TIER_RANK: dict[str, int] = {"S0": 0, "S1": 1, "S2": 2, "S3": 3}
TIERS: tuple[Tier, ...] = ("S0", "S1", "S2", "S3")
HostKind = Literal["endpoint", "server", "compute"]
ProvenanceName = Literal["TAINTED", "DERIVED", "SYSTEM", "TRUSTED"]

Ident = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:@/+=-]+$")]
ShortText = Annotated[str, Field(max_length=512)]
LongText = Annotated[str, Field(max_length=8192)]
B64 = Annotated[str, Field(max_length=2_000_000, pattern=r"^[A-Za-z0-9_-]*$")]
Hex64 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
UnixTime = Annotated[int, Field(ge=0, le=10**11)]
Rung = Annotated[int, Field(ge=0, le=4)]
Permille = Annotated[int, Field(ge=0, le=1000)]


def tier_min(*tiers: str) -> Tier:
    t = min(tiers, key=lambda x: TIER_RANK[x])
    return TIERS[TIER_RANK[t]]


def tier_le(a: str, b: str) -> bool:
    return TIER_RANK[a] <= TIER_RANK[b]


class Model(BaseModel):
    """Strict base: unknown fields forbidden, no type coercion (INJ-3)."""

    model_config = ConfigDict(extra="forbid", strict=True)

    def dump(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


class PublicKey(Model):
    alg: Literal["Ed25519", "X25519"]
    kid: Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]
    pub: B64

    @model_validator(mode="after")
    def _check(self) -> PublicKey:
        raw = unb64u(self.pub)
        if len(raw) != KEY_BYTES:
            raise ValueError("public key must be 32 bytes")
        if kid_of(raw) != self.kid:
            raise ValueError("kid does not match public key")
        return self

    def raw(self) -> bytes:
        return unb64u(self.pub)

    @classmethod
    def ed25519(cls, raw: bytes) -> PublicKey:
        return cls(alg="Ed25519", kid=kid_of(raw), pub=b64u(raw))

    @classmethod
    def x25519(cls, raw: bytes) -> PublicKey:
        return cls(alg="X25519", kid=kid_of(raw), pub=b64u(raw))


class Signature(Model):
    kid: Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]
    sig: B64


class SignedObject(Model):
    """Envelope for every signed object (RIB-ICD-006 §2)."""

    kind: Annotated[str, Field(pattern=r"^[a-z_]{1,32}$")]
    body: dict[str, Any]
    sigs: Annotated[list[Signature], Field(min_length=1, max_length=16)]
    cert: SignedObject | None = None

    def to_json(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    @classmethod
    def parse(cls, obj: Any) -> SignedObject:
        try:
            return cls.model_validate(obj)
        except Exception as exc:  # pydantic.ValidationError and type errors
            raise VerificationError(f"malformed signed object: {exc}") from exc
