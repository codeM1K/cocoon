"""Hive wire protocol (RIB-ICD-006 §5): frames, signed messages, the verification order.

Requirements: HIV-3, HIV-4, HIV-9, INJ-3.
"""

from __future__ import annotations

import asyncio
import json
import struct
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from ribosome.clock import Clock
from ribosome.crypto import SigningKey, canonical, random_id
from ribosome.errors import VerificationError
from ribosome.schemas.common import Model, SignedObject
from ribosome.schemas.governance import Certificate, Genome, TrustAnchor
from ribosome.schemas.hive import PAYLOAD_MODELS, HiveBody
from ribosome.signing import Verifier, parse_body, sign_object

LEN = struct.Struct(">I")
DEFAULT_MAX_FRAME = 1024 * 1024
DEFAULT_SKEW = 300


def encode_frame(obj: SignedObject, max_bytes: int = DEFAULT_MAX_FRAME) -> bytes:
    data = canonical(obj.to_json())
    if len(data) > max_bytes:
        raise ValueError("frame exceeds the maximum size")
    return LEN.pack(len(data)) + data


async def read_frame(reader: asyncio.StreamReader, max_bytes: int) -> bytes | None:
    """Read one frame. Returns None on a clean end of stream. HIV-9: the length is checked
    before a single body byte is read."""
    try:
        head = await reader.readexactly(4)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise VerificationError("truncated frame header") from exc
    (n,) = LEN.unpack(head)
    if n == 0 or n > max_bytes:
        raise VerificationError(f"frame of {n} bytes refused (limit {max_bytes})")
    return await reader.readexactly(n)


def build_message(type_: str, payload: Model | dict[str, Any], key: SigningKey,
                  cert_obj: SignedObject, sender: str, now: int) -> SignedObject:
    p = payload.dump() if isinstance(payload, Model) else payload
    PAYLOAD_MODELS[type_].model_validate(p)
    body = HiveBody(msg_id=random_id(16), type=type_, sender=sender, sent_at=now,  # type: ignore[arg-type]
                    payload=p)
    return sign_object("hive_message", body, [key], cert=cert_obj)


class MessageVerifier:
    """Applies the normative verification order to incoming frames."""

    def __init__(self, anchor: TrustAnchor, revoked: Callable[[], set[str]],
                 genome: Callable[[], Genome | None], clock: Clock,
                 cache_size: int = 200_000) -> None:
        self.verifier = Verifier(anchor)
        self.revoked = revoked
        self.genome = genome
        self.clock = clock
        # msg_id -> sent_at. Entries leave only when they fall out of the skew window, so a
        # sender cannot flush the cache to replay a message that is still fresh (HIV-4). If the
        # cache is full of fresh entries, new messages are refused: flooding costs availability,
        # never integrity.
        self._seen: OrderedDict[str, int] = OrderedDict()
        self._cache = cache_size

    def skew(self) -> int:
        g = self.genome()
        return g.hive.clock_skew_s if g else DEFAULT_SKEW

    def max_frame(self) -> int:
        g = self.genome()
        return g.hive.max_frame_bytes if g else DEFAULT_MAX_FRAME

    def verify(self, frame: bytes) -> tuple[HiveBody, Model, Certificate]:
        # 2. parse and validate the envelope
        try:
            raw = json.loads(frame)
        except ValueError as exc:
            raise VerificationError("frame is not JSON") from exc
        obj = SignedObject.parse(raw)
        if obj.kind != "hive_message":
            raise VerificationError("not a hive message")
        # 3–4. certificate, then the message signature by the certified key
        g = self.genome()
        body, cert = self.verifier.ribosome_signed(
            obj, "hive_message", self.clock(), self.revoked(),
            g.max_cert_lifetime_s if g else None)
        msg = parse_body(HiveBody, body)
        if msg.sender != cert.ribosome_id:
            raise VerificationError("sender does not match the certificate")
        # 5. payload schema, unknown fields forbidden (INJ-3)
        payload = parse_body(PAYLOAD_MODELS[msg.type], msg.payload)
        # 6. freshness and replay (HIV-4)
        if abs(msg.sent_at - self.clock()) > self.skew():
            raise VerificationError("message outside the clock-skew window")
        if msg.msg_id in self._seen:
            raise VerificationError("replayed message")
        horizon = self.clock() - self.skew() - 1
        while self._seen:
            oldest_id, oldest_at = next(iter(self._seen.items()))
            if oldest_at >= horizon:
                break
            del self._seen[oldest_id]
        if len(self._seen) >= self._cache:
            stale = [k for k, t in self._seen.items() if t < horizon]
            for k in stale:
                del self._seen[k]
            if len(self._seen) >= self._cache:
                raise VerificationError("replay cache full; message refused")
        self._seen[msg.msg_id] = msg.sent_at
        return msg, payload, cert
