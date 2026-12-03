"""Model runtime providers (RIB-ICD-006 §9).

Providers expose text generation only. No provider accepts tools or function definitions, so the
reader's model can never call anything (INJ-5).
"""

from __future__ import annotations

import ipaddress
import json
import urllib.request
from typing import Any, Protocol
from urllib.parse import urlparse

from ribosome.crypto import sha256_hex
from ribosome.errors import PolicyError
from ribosome.schemas.common import TIER_RANK


class ModelProvider(Protocol):
    """``classification`` is the sight tier of the content in the prompt. Local providers
    ignore it; the hive provider sends the request only to a host cleared for it (HIV-6)."""

    name: str

    def generate(self, system: str, prompt: str, max_tokens: int = 512,
                 json_mode: bool = False, classification: str = "S3") -> str: ...


class StubProvider:
    """Deterministic, offline provider for tests and dry runs."""

    name = "stub"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def generate(self, system: str, prompt: str, max_tokens: int = 512,
                 json_mode: bool = False, classification: str = "S3") -> str:
        self.calls.append((system, prompt))
        tag = sha256_hex(prompt.encode("utf-8"))[:8]
        if json_mode:
            return json.dumps({"summary": f"Summary unavailable (stub model, input {tag}).",
                               "category": "other"})
        return f"Draft prepared from structured facts only (stub model, input {tag})."


def _check_url(url: str) -> str:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.netloc:
        raise ValueError(f"model runtime URL must be http(s): {url!r}")
    return url.rstrip("/")


def is_loopback(url: str) -> bool:
    host = urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False  # a name other than localhost may resolve anywhere


class _DirectRuntime:
    """A model runtime called directly over HTTP (SEE-2, SEE-12).

    A runtime on this host's loopback interface may receive any tier. A runtime elsewhere is a
    plaintext egress path, so it receives S0 content only: S1-S3 content leaves the host only as
    end-to-end encrypted inference to a compute ribosome whose certificate clears it (HIV-6), that
    is, through ``provider = "hive"``. Configuration cannot raise the limit; only code can, for
    synthetic content (the demo and ``tools/reader_eval.py``)."""

    name: str
    url: str
    clearance: str

    def _admit(self, classification: str) -> None:
        if TIER_RANK.get(classification, TIER_RANK["S3"]) > TIER_RANK[self.clearance]:
            raise PolicyError(
                f"{self.name} at {self.url} is not on this host and may receive "
                f"{self.clearance} content only; {classification} content leaves the host only "
                "as encrypted inference to a cleared compute ribosome (SEE-2): use "
                'provider = "hive"')


def _post_json(url: str, payload: dict[str, Any], timeout: float,
               headers: dict[str, str] | None = None) -> Any:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",  # noqa: S310 (scheme checked)
                                 headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read(8 * 1024 * 1024))


THINK_LEVELS = ("low", "medium", "high")


class OllamaProvider(_DirectRuntime):
    """``think`` is off by default: a thinking model (e.g. qwen3) otherwise spends the whole
    token budget reasoning and returns an empty answer, which the reader must reject. Some
    models (gpt-oss) cannot turn reasoning off and ignore ``false``; for those, ``"low"`` keeps
    it short enough for the reader's budget (RIB-TR-013 TR-F7)."""

    def __init__(self, url: str, model: str, timeout: float = 120.0,
                 clearance: str | None = None, think: bool | str = False) -> None:
        if not isinstance(think, bool) and think not in THINK_LEVELS:
            raise ValueError(f"think must be true, false or one of {THINK_LEVELS}: {think!r}")
        self.url = _check_url(url)
        self.model = model
        self.timeout = timeout
        self.think = think
        self.name = f"ollama:{model}"
        self.clearance = clearance or ("S3" if is_loopback(self.url) else "S0")

    def generate(self, system: str, prompt: str, max_tokens: int = 512,
                 json_mode: bool = False, classification: str = "S3") -> str:
        self._admit(classification)
        payload: dict[str, Any] = {
            "model": self.model, "system": system, "prompt": prompt, "stream": False,
            "think": self.think, "options": {"num_predict": max_tokens},
        }
        if json_mode:
            payload["format"] = "json"
        out = _post_json(self.url + "/api/generate", payload, self.timeout)
        return str(out.get("response", ""))


class OpenAICompatProvider(_DirectRuntime):
    """OpenAI-compatible chat endpoint, e.g. the llama.cpp server."""

    def __init__(self, url: str, model: str, timeout: float = 120.0,
                 api_key: str | None = None, clearance: str | None = None) -> None:
        self.url = _check_url(url)
        self.model = model
        self.timeout = timeout
        self.api_key = api_key
        self.name = f"openai:{model}"
        self.clearance = clearance or ("S3" if is_loopback(self.url) else "S0")

    def generate(self, system: str, prompt: str, max_tokens: int = 512,
                 json_mode: bool = False, classification: str = "S3") -> str:
        self._admit(classification)
        payload: dict[str, Any] = {
            "model": self.model, "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": prompt}],
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else None
        out = _post_json(self.url + "/v1/chat/completions", payload, self.timeout, headers)
        return str(out["choices"][0]["message"]["content"])


def provider_from_config(cfg: dict[str, Any]) -> ModelProvider:
    """A direct provider from a ``[models.*]`` or ``[hive.serve.*]`` table. ``provider = "hive"``
    is wired by ``ribosome run``, which owns the hive node."""
    if "clearance" in cfg:
        raise ValueError("a model runtime's clearance cannot be configured: content above S0 "
                         "reaches a runtime on another host only through a compute ribosome "
                         'on that host (provider = "hive"; SEE-2)')
    kind = cfg.get("provider", "stub")
    if kind == "hive":
        raise ValueError('provider = "hive" is wired by ribosome run and needs [hive] enabled')
    if kind == "stub":
        return StubProvider()
    if kind == "ollama":
        return OllamaProvider(str(cfg["url"]), str(cfg["model"]), think=cfg.get("think", False))
    if kind == "openai":
        return OpenAICompatProvider(str(cfg["url"]), str(cfg["model"]))
    raise ValueError(f"unknown model provider {kind!r}")
