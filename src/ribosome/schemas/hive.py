"""Hive message bodies and payloads (RIB-ICD-006 §5). Unknown fields are forbidden (INJ-3)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field

from ribosome.schemas.common import (
    B64,
    Hex64,
    Ident,
    Model,
    ShortText,
    SignedObject,
    Tier,
    UnixTime,
)

MessageType = Literal[
    "HAVE", "WANT", "CHUNK", "ADVERT", "INFER_REQUEST", "INFER_RESULT", "RELAY", "ERROR",
]

CHUNK_BYTES = 256 * 1024


class HiveBody(Model):
    msg_id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    type: MessageType
    sender: Ident
    sent_at: UnixTime
    payload: dict[str, Any]


class Have(Model):
    artifacts: Annotated[list[Hex64], Field(max_length=1024)]


class Want(Model):
    sha256: Hex64
    offset: Annotated[int, Field(ge=0)]
    length: Annotated[int, Field(ge=1, le=CHUNK_BYTES)]


class Chunk(Model):
    sha256: Hex64
    offset: Annotated[int, Field(ge=0)]
    total_size: Annotated[int, Field(ge=0)]
    data: B64


class Advert(Model):
    accepts_inference: bool
    clearance: Tier | None
    models: Annotated[list[ShortText], Field(max_length=32)]
    queue_len: Annotated[int, Field(ge=0)]
    hive_host: Annotated[str, Field(min_length=1, max_length=64)]
    hive_port: Annotated[int, Field(ge=1, le=65535)]


class InferRequest(Model):
    request_id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    model: ShortText
    classification: Tier
    eph_pub: B64
    nonce: B64
    ciphertext: B64
    deadline: UnixTime


class InferResult(Model):
    request_id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    status: Literal["ok", "refused", "error"]
    nonce: B64
    ciphertext: B64
    reason: ShortText


class Relay(Model):
    object: SignedObject


class Error(Model):
    code: Annotated[str, Field(max_length=64)]
    detail: ShortText


PAYLOAD_MODELS: dict[str, type[Model]] = {
    "HAVE": Have,
    "WANT": Want,
    "CHUNK": Chunk,
    "ADVERT": Advert,
    "INFER_REQUEST": InferRequest,
    "INFER_RESULT": InferResult,
    "RELAY": Relay,
    "ERROR": Error,
}

RELAYABLE_KINDS: frozenset[str] = frozenset(
    {"genome", "halt_order", "resume_order", "revocation_list"}
)

__all__ = ["PAYLOAD_MODELS", "RELAYABLE_KINDS", "HiveBody", "Ident"]
