"""Client for the governance API (RIB-ICD-006 §6).

Transport is pluggable: HTTP for deployments, in-process for fast tests. A transport failure
raises ``OSError`` so the runtime can switch to disconnected mode (QR-06).
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import urlparse

from ribosome.clock import Clock, system_clock
from ribosome.crypto import SigningKey, random_id
from ribosome.errors import PolicyError, RibosomeError, VerificationError
from ribosome.schemas.common import SignedObject
from ribosome.schemas.governance import GovRequest
from ribosome.signing import sign_object


class Transport(Protocol):
    def __call__(self, method: str, path: str, body: Any | None,
                 headers: dict[str, str] | None = None) -> tuple[int, Any]: ...


class HttpTransport:
    """``ca_file`` pins the plane's TLS certificate for an https URL (RIB-TR-016)."""

    def __init__(self, base_url: str, timeout: float = 15.0, ca_file: str | None = None) -> None:
        u = urlparse(base_url)
        if u.scheme not in ("http", "https") or not u.netloc:
            raise ValueError(f"governance URL must be http(s): {base_url!r}")
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.context: ssl.SSLContext | None = None
        if u.scheme == "https":
            from ribosome.governance.tls import client_context

            self.context = client_context(ca_file)

    def __call__(self, method: str, path: str, body: Any | None,
                 headers: dict[str, str] | None = None) -> tuple[int, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(  # noqa: S310 (scheme checked in __init__)
            self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout,  # noqa: S310
                                        context=self.context) as resp:
                return resp.status, json.loads(resp.read(32 * 1024 * 1024))
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read(1024 * 1024))
            except ValueError:
                return exc.code, {"error": "http", "detail": str(exc)}
            finally:
                exc.close()  # an error response holds the connection open too (TR-L3)
        except urllib.error.URLError as exc:
            raise OSError(f"governance unreachable: {exc.reason}") from exc


def _raise_for(status: int, payload: Any) -> None:
    if status == 200:
        return
    detail = payload.get("detail", "") if isinstance(payload, dict) else str(payload)
    if status == 401:
        raise VerificationError(detail)
    if status == 403:
        raise PolicyError(detail)
    raise RibosomeError(f"governance error {status}: {detail}")


class GovClient:
    def __init__(self, transport: Transport, key: SigningKey,
                 cert: Callable[[], SignedObject], clock: Clock = system_clock) -> None:
        self.transport = transport
        self.key = key
        self.cert = cert
        self.clock = clock

    def get(self, path: str) -> dict[str, Any]:
        status, payload = self.transport("GET", path, None)
        _raise_for(status, payload)
        return dict(payload)

    def request(self, op: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        body = GovRequest.model_validate({
            "op": op, "request_id": random_id(16), "sent_at": self.clock(), "args": args or {}})
        obj = sign_object("gov_request", body, [self.key], cert=self.cert())
        status, payload = self.transport("POST", "/v1/request", obj.to_json())
        _raise_for(status, payload)
        return dict(payload)


def enrol_request(transport: Transport, body: dict[str, Any]) -> dict[str, Any]:
    status, payload = transport("POST", "/v1/enrol", body)
    _raise_for(status, payload)
    return dict(payload)


class LocalTransport:
    """In-process transport bound to a :class:`GovernancePlane` (tests, demo)."""

    def __init__(self, plane: Any) -> None:
        self.plane = plane
        self.online = True

    def __call__(self, method: str, path: str, body: Any | None,
                 headers: dict[str, str] | None = None) -> tuple[int, Any]:
        from ribosome.governance.server import _status_for
        from ribosome.schemas.common import PublicKey

        if not self.online:
            raise OSError("governance unreachable (simulated)")
        p = self.plane
        try:
            if method == "GET" and path == "/v1/genome":
                obj = p.current_genome_obj()
                return 200, {"genome": obj.to_json() if obj else None}
            if method == "GET" and path == "/v1/revocations":
                return 200, {"revocations": p.revocations_obj().to_json()}
            if method == "GET" and path == "/v1/orders":
                return 200, {"orders": p.orders()}
            if method == "GET" and path == "/v1/anchor":
                return 200, p.anchor_info()
            if method == "POST" and path == "/v1/enrol":
                if not isinstance(body, dict):
                    raise VerificationError("body must be an object")
                return 200, p.enrol(str(body["token"]), str(body["host_id"]),
                                    PublicKey.model_validate(body["sign_key"]),
                                    PublicKey.model_validate(body["kx_key"]),
                                    PublicKey.model_validate(body["principal_key"]))
            if method == "POST" and path == "/v1/request":
                return 200, p.handle_request(SignedObject.parse(body))
        except (RibosomeError, ValueError) as exc:
            return _status_for(exc), {"error": type(exc).__name__, "detail": str(exc)}
        return 404, {"error": "not_found", "detail": path}
