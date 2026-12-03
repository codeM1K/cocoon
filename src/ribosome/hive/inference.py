"""End-to-end encrypted inference over the hive (CRY-3; HIV-6, HIV-7, HIV-8, INJ-9, SEE-2).

The compute host decrypts in memory, runs the model and encrypts the answer. Nothing is written
to disk and nothing about the payload is logged (HIV-7).
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ribosome.crypto import KxKey, aead_decrypt, aead_encrypt, b64u, hkdf, unb64u
from ribosome.errors import PolicyError, VerificationError
from ribosome.models import ModelProvider
from ribosome.schemas.common import TIER_RANK
from ribosome.schemas.governance import Certificate
from ribosome.schemas.hive import InferRequest, InferResult

INFO_REQ = b"ribosome/infer/req"
INFO_RESP = b"ribosome/infer/resp"


def _aad(request_id: str, model: str, classification: str) -> bytes:
    return f"{request_id}|{model}|{classification}".encode()


@dataclass
class PendingRequest:
    request: InferRequest
    resp_key: bytes


def seal_request(host_kx_pub: bytes, request_id: str, model: str, classification: str,
                 plaintext: dict[str, Any], deadline: int) -> PendingRequest:
    eph = KxKey.generate()
    shared = eph.exchange(host_kx_pub)
    salt = request_id.encode()
    k_req = hkdf(shared, salt, INFO_REQ)
    k_resp = hkdf(shared, salt, INFO_RESP)
    nonce, ct = aead_encrypt(k_req, json.dumps(plaintext).encode(),
                             _aad(request_id, model, classification))
    req = InferRequest(request_id=request_id, model=model, classification=classification,  # type: ignore[arg-type]
                       eph_pub=b64u(eph.public_raw()), nonce=b64u(nonce), ciphertext=b64u(ct),
                       deadline=deadline)
    return PendingRequest(req, k_resp)


def open_result(pending: PendingRequest, result: InferResult) -> str:
    if result.request_id != pending.request.request_id:
        raise VerificationError("result for another request")
    if result.status != "ok":
        raise VerificationError(f"inference {result.status}: {result.reason}")
    r = pending.request
    pt = aead_decrypt(pending.resp_key, unb64u(result.nonce), unb64u(result.ciphertext),
                      _aad(r.request_id, r.model, r.classification))
    text = json.loads(pt)["text"]
    if not isinstance(text, str):
        raise VerificationError("malformed inference result")
    return text


class InferenceService:
    """Runs on a compute host whose certificate authorises it (HIV-8)."""

    def __init__(self, cert: Certificate, kx_key: KxKey, providers: dict[str, ModelProvider],
                 max_queue: int = 4, stopped: Callable[[], bool] = lambda: False) -> None:
        self.cert = cert
        self.stopped = stopped  # halted, paused or wiped: a stopped ribosome serves no one (HIV-12)
        self.kx_key = kx_key
        self.providers = providers
        self._slots = threading.BoundedSemaphore(max_queue)
        self._active = 0
        self._lock = threading.Lock()

    @property
    def queue_len(self) -> int:
        return self._active

    def _refuse(self, req: InferRequest, reason: str) -> InferResult:
        return InferResult(request_id=req.request_id, status="refused", nonce="", ciphertext="",
                           reason=reason)

    def handle(self, req: InferRequest, now: int) -> InferResult:
        c = self.cert
        if self.stopped():
            return self._refuse(req, "this host is halted")  # RIB-TR-016 TR-M1
        if not c.serves_inference or c.clearance is None:
            return self._refuse(req, "not a compute host")
        if TIER_RANK[req.classification] > TIER_RANK[c.clearance]:
            return self._refuse(req, "classification above clearance")  # HIV-6
        provider = self.providers.get(req.model)
        if provider is None:
            return self._refuse(req, "model not served")
        if now > req.deadline:
            return self._refuse(req, "deadline passed")
        if not self._slots.acquire(blocking=False):
            return self._refuse(req, "queue full")
        try:
            with self._lock:
                self._active += 1
            shared = self.kx_key.exchange(unb64u(req.eph_pub))
            salt = req.request_id.encode()
            aad = _aad(req.request_id, req.model, req.classification)
            plain = json.loads(aead_decrypt(hkdf(shared, salt, INFO_REQ), unb64u(req.nonce),
                                            unb64u(req.ciphertext), aad))
            text = provider.generate(str(plain.get("system", "")), str(plain["prompt"]),
                                     int(plain.get("max_tokens", 512)),
                                     bool(plain.get("json_mode", False)),
                                     classification=req.classification)
            nonce, ct = aead_encrypt(hkdf(shared, salt, INFO_RESP),
                                     json.dumps({"text": text}).encode(), aad)
            return InferResult(request_id=req.request_id, status="ok", nonce=b64u(nonce),
                               ciphertext=b64u(ct), reason="")
        except (VerificationError, PolicyError, ValueError, KeyError, OSError):
            return InferResult(request_id=req.request_id, status="error", nonce="",
                               ciphertext="", reason="processing failed")
        finally:
            with self._lock:
                self._active -= 1
            self._slots.release()


class HiveProvider:
    """A model provider that brokers to a compute host. Its output is TAINTED (INJ-9), so it is
    for the reader only; the planner's model must be local."""

    def __init__(self, node: Any, model: str) -> None:
        self.node = node
        self.model = model
        self.name = f"hive:{model}"

    def generate(self, system: str, prompt: str, max_tokens: int = 512,
                 json_mode: bool = False, classification: str = "S3") -> str:
        result: str = self.node.infer(self.model, classification, system, prompt,
                                      max_tokens, json_mode)
        return result
