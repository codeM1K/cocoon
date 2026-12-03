from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from ribosome.cli import main
from ribosome.models import OllamaProvider, OpenAICompatProvider, provider_from_config


@pytest.fixture
def fake_runtime() -> Iterator[tuple[str, list[dict[str, Any]]]]:
    seen: list[dict[str, Any]] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append({"path": self.path, "body": body,
                         "auth": self.headers.get("Authorization")})
            if self.path == "/api/generate":
                out = {"response": '{"summary": "ok", "category": "other"}'}
            else:
                out = {"choices": [{"message": {"content": "drafted"}}]}
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", seen
    httpd.shutdown()
    httpd.server_close()


@pytest.mark.req("INJ-5")
def test_model_providers_send_no_tools(fake_runtime: tuple[str, list[dict[str, Any]]]) -> None:
    url, seen = fake_runtime
    o = OllamaProvider(url, "qwen2.5:7b")
    assert json.loads(o.generate("sys", "prompt", 50, json_mode=True))["summary"] == "ok"
    oa = OpenAICompatProvider(url, "local", api_key="k")
    assert oa.generate("sys", "prompt", 50) == "drafted"
    assert seen[0]["path"] == "/api/generate" and seen[0]["body"]["format"] == "json"
    assert seen[0]["body"]["stream"] is False
    assert seen[0]["body"]["think"] is False  # thinking would starve the reader's token budget
    assert seen[1]["path"] == "/v1/chat/completions" and seen[1]["auth"] == "Bearer k"
    for s in seen:
        assert "tools" not in s["body"] and "functions" not in s["body"]
    with pytest.raises(ValueError):
        OllamaProvider("file:///etc/passwd", "x")
    assert provider_from_config({"provider": "ollama", "url": url, "model": "m"}).name == "ollama:m"
    with pytest.raises(ValueError):
        provider_from_config({"provider": "magic"})


def test_ollama_reasoning_setting(fake_runtime: tuple[str, list[dict[str, Any]]]) -> None:
    """RIB-TR-013 TR-F7: gpt-oss ignores ``think: false``; ``"low"`` keeps its reasoning
    inside the reader's budget. Anything else is a configuration error, not a silent false."""
    url, seen = fake_runtime
    for value in (True, "low", "medium", "high"):
        p = provider_from_config({"provider": "ollama", "url": url, "model": "m", "think": value})
        p.generate("sys", "prompt", 50, json_mode=True)
        assert seen[-1]["body"]["think"] == value
    for bad in ("yes", "off", 1, None):
        with pytest.raises(ValueError, match="think"):
            provider_from_config({"provider": "ollama", "url": url, "model": "m", "think": bad})


@pytest.mark.req("GOV-1")
def test_offline_m_of_n_signing_through_the_cli(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RIBOSOME_PASSPHRASE", "key holder passphrase")
    k = {n: str(tmp_path / f"{n}.key") for n in ("g1", "g2", "g3", "halt", "ca", "ledger")}
    for path in k.values():
        assert main(["gov", "keygen", "--out", path]) == 0
    anchor = tmp_path / "anchor.json"
    assert main(["gov", "anchor", "--enterprise", "ACME", "--genome-keys", k["g1"], k["g2"],
                 k["g3"], "--genome-threshold", "2", "--halt-keys", k["halt"], "--ca-key",
                 k["ca"], "--ledger-key", k["ledger"], "--url", "http://127.0.0.1:1",
                 "--out", str(anchor)]) == 0
    body = tmp_path / "genome.json"
    assert main(["gov", "genome-template", "--out", str(body)]) == 0
    s1, s2, both = (tmp_path / f"{n}.json" for n in ("s1", "s2", "both"))
    assert main(["gov", "sign", "--kind", "genome", "--in", str(body), "--key", k["g1"],
                 "--out", str(s1)]) == 0
    assert main(["gov", "sign", "--kind", "genome", "--in", str(body), "--key", k["g3"],
                 "--out", str(s2)]) == 0
    assert main(["gov", "combine", "--in", str(s1), str(s2), "--out", str(both)]) == 0

    from ribosome.clock import system_clock
    from ribosome.errors import VerificationError
    from ribosome.schemas.common import SignedObject
    from ribosome.schemas.governance import TrustAnchor
    from ribosome.signing import Verifier

    v = Verifier(TrustAnchor.model_validate_json(anchor.read_text(encoding="utf-8")))
    load = lambda p: SignedObject.parse(json.loads(p.read_text(encoding="utf-8")))  # noqa: E731
    assert v.genome(load(both), system_clock()).version == 1
    with pytest.raises(VerificationError):
        v.genome(load(s1), system_clock())
