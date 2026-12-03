"""The governance API over TLS between hosts (RIB-TR-016): a pinned self-signed certificate."""

from __future__ import annotations

import stat
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509

from ribosome.agent.govclient import HttpTransport
from ribosome.agent.runtime import GOV_CA_FILE, Ribosome
from ribosome.cli import main
from ribosome.governance.server import serve
from ribosome.governance.tls import make_self_signed, server_context
from tests.conftest import OPERATOR_TOKEN, PASSPHRASE, FakeProbe, World


def _write_cert(d: Path, hosts: list[str]) -> tuple[Path, Path]:
    cert, key = make_self_signed(hosts)
    (d / "cert.pem").write_bytes(cert)
    (d / "key.pem").write_bytes(key)
    return d / "cert.pem", d / "key.pem"


@pytest.fixture
def tls_world(world: World) -> Iterator[tuple[World, str, Path]]:
    cert, key = _write_cert(world.tmp, ["127.0.0.1", "localhost"])
    httpd = serve(world.plane, "127.0.0.1", 0, server_context(cert, key))
    yield world, f"https://127.0.0.1:{httpd.server_address[1]}", cert
    httpd.shutdown()
    httpd.server_close()


@pytest.mark.req("GOV-10", "SEE-2")
def test_api_over_tls_with_the_pinned_certificate_only(tls_world: tuple[World, str, Path],
                                                        tmp_path: Path) -> None:
    world, url, cert = tls_world
    status, out = HttpTransport(url, ca_file=str(cert))("GET", "/v1/anchor", None)
    assert status == 200 and len(str(out["fingerprint"])) == 64
    with pytest.raises(OSError):  # the host's trust store does not know the plane
        HttpTransport(url)("GET", "/v1/anchor", None)
    other, _ = _write_cert(tmp_path, ["127.0.0.1"])
    with pytest.raises(OSError):  # another certificate for the same address is not the pin
        HttpTransport(url, ca_file=str(other))("GET", "/v1/anchor", None)
    with pytest.raises(OSError):  # plain HTTP to the TLS port gets nothing
        HttpTransport(url.replace("https://", "http://"))("GET", "/v1/anchor", None)


@pytest.mark.req("GOV-10")
def test_certificate_must_name_the_address_used(world: World) -> None:
    cert, key = _write_cert(world.tmp, ["10.0.0.99"])
    httpd = serve(world.plane, "127.0.0.1", 0, server_context(cert, key))
    try:
        with pytest.raises(OSError):
            HttpTransport(f"https://127.0.0.1:{httpd.server_address[1]}",
                          ca_file=str(cert))("GET", "/v1/anchor", None)
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.req("GOV-10", "GOV-13")
def test_a_ribosome_enrolled_over_tls_keeps_the_pin(tls_world: tuple[World, str, Path]) -> None:
    world, url, cert = tls_world
    t = HttpTransport(url, ca_file=str(cert))
    status, out = t("POST", "/v1/operator/enrol_token", {
        "host_id": "gpu9", "host_kind": "compute", "role": "Platform", "principal_id": "p9",
        "principal_name": "P", "principal_kind": "service_owner", "clearance": "S2",
        "serves_inference": True}, {"Authorization": f"Bearer {OPERATOR_TOKEN}"})
    assert status == 200
    home = world.tmp / "gpu9"
    Ribosome.enrol(home, t, token=str(out["token"]), host_id="gpu9", anchor=world.anchor,
                 principal_passphrase=PASSPHRASE, governance_url=url, clock=world.clock,
                 governance_ca=cert.read_bytes())
    assert (home / GOV_CA_FILE).read_bytes() == cert.read_bytes()
    assert f'ca_file = "{GOV_CA_FILE}"' in (home / "config.toml").read_text(encoding="utf-8")
    c = Ribosome(home, clock=world.clock, probe=FakeProbe(hostname="gpu9"), check_host_busy=False)
    try:
        assert c.sync() and c.connected  # every later request uses the pinned certificate
    finally:
        c.store.close()


@pytest.mark.req("GOV-10")
def test_cli_writes_a_certificate_for_every_address(tmp_path: Path,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["gov", "tls-cert", "--dir", str(tmp_path), "--host", "10.0.0.5",
                 "--host", "gov.example"]) == 0
    assert "TLS fingerprint:" in capsys.readouterr().out
    cert = x509.load_pem_x509_certificate((tmp_path / "tls" / "cert.pem").read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert {str(ip) for ip in san.get_values_for_type(x509.IPAddress)} == {"10.0.0.5"}
    assert san.get_values_for_type(x509.DNSName) == ["gov.example"]
    if sys.platform != "win32":
        assert stat.S_IMODE((tmp_path / "tls" / "key.pem").stat().st_mode) == 0o600
