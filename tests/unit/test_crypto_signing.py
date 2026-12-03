from __future__ import annotations

import sys
from pathlib import Path

import pytest

from ribosome.clock import ManualClock
from ribosome.crypto import (
    KxKey,
    SigningKey,
    aead_decrypt,
    aead_encrypt,
    b64u,
    canonical,
    ed25519_verify,
    hkdf,
    open_with_passphrase,
    seal_with_passphrase,
    signature_input,
    unb64u,
)
from ribosome.errors import VerificationError
from ribosome.governance.authority import (
    AnchorKeys,
    CertificateAuthority,
    anchor_from_keys,
    make_halt,
    sign_genome,
    sign_halt,
    sign_resume,
)
from ribosome.governance.defaults import default_genome
from ribosome.keys import (
    PRINCIPAL_LABEL,
    load_sealed_key,
    read_secret,
    save_sealed_key,
    write_secret,
)
from ribosome.schemas.common import PublicKey, Signature, SignedObject
from ribosome.schemas.governance import HaltScope
from ribosome.signing import Verifier, combine, sign_object, verify_threshold


@pytest.mark.req("CRY-1")
def test_canonical_encoding_is_stable_and_rejects_floats() -> None:
    assert canonical({"b": 1, "a": [True, None, "é"]}) == '{"a":[true,null,"é"],"b":1}'.encode()
    with pytest.raises(ValueError):
        canonical({"x": 1.5})


@pytest.mark.req("CRY-1")
def test_signature_is_domain_separated_by_kind() -> None:
    k = SigningKey.generate()
    obj = sign_object("genome", {"x": 1}, [k])
    pk = PublicKey.ed25519(k.public_raw())
    assert verify_threshold(obj, "genome", [pk], 1) == {"x": 1}
    # the same signature presented as another kind does not verify
    forged = SignedObject(kind="halt_order", body=obj.body, sigs=obj.sigs)
    with pytest.raises(VerificationError):
        verify_threshold(forged, "halt_order", [pk], 1)
    assert signature_input("a", {}) != signature_input("b", {})


@pytest.mark.req("CRY-1", "QR-09")
def test_tampered_body_is_rejected() -> None:
    k = SigningKey.generate()
    obj = sign_object("genome", {"x": 1}, [k])
    tampered = SignedObject(kind="genome", body={"x": 2}, sigs=obj.sigs)
    with pytest.raises(VerificationError):
        verify_threshold(tampered, "genome", [PublicKey.ed25519(k.public_raw())], 1)


def test_b64u_rejects_non_canonical() -> None:
    assert unb64u(b64u(b"\x00\xff")) == b"\x00\xff"
    with pytest.raises(VerificationError):
        unb64u("AP8=")  # padding is not canonical


@pytest.mark.req("CRY-2")
def test_aead_nonce_is_random_and_aad_is_bound() -> None:
    key = b"k" * 32
    n1, c1 = aead_encrypt(key, b"secret", b"aad")
    n2, c2 = aead_encrypt(key, b"secret", b"aad")
    assert len(n1) == 12 and n1 != n2 and c1 != c2
    assert aead_decrypt(key, n1, c1, b"aad") == b"secret"
    with pytest.raises(VerificationError):
        aead_decrypt(key, n1, c1, b"other")


@pytest.mark.req("CRY-3")
def test_x25519_hkdf_agreement() -> None:
    a, b = KxKey.generate(), KxKey.generate()
    s1 = hkdf(a.exchange(b.public_raw()), b"salt", b"info")
    s2 = hkdf(b.exchange(a.public_raw()), b"salt", b"info")
    assert s1 == s2 and len(s1) == 32


@pytest.mark.req("CRY-4")
def test_principal_key_sealed_with_passphrase(tmp_path: Path) -> None:
    k = SigningKey.generate()
    path = tmp_path / "principal.key"
    save_sealed_key(path, k, "pass phrase", PRINCIPAL_LABEL)
    assert k.raw() not in path.read_bytes()
    assert load_sealed_key(path, "pass phrase", PRINCIPAL_LABEL).kid == k.kid
    with pytest.raises(VerificationError):
        load_sealed_key(path, "wrong", PRINCIPAL_LABEL)
    blob = seal_with_passphrase(b"x", "p", "label-a")
    with pytest.raises(VerificationError):
        open_with_passphrase(blob, "p", "label-b")


@pytest.mark.req("PRV-1")
def test_secret_file_is_protected(tmp_path: Path) -> None:
    path = tmp_path / "s.key"
    write_secret(path, b"0123456789abcdef0123456789abcdef")
    assert read_secret(path) == b"0123456789abcdef0123456789abcdef"
    if sys.platform == "win32":
        assert b"0123456789abcdef" not in path.read_bytes()  # DPAPI-wrapped
    else:
        assert (path.stat().st_mode & 0o077) == 0
        path.chmod(0o644)
        with pytest.raises(VerificationError):
            read_secret(path)


# --------------------------------------------------------------------------- thresholds


@pytest.fixture
def keys() -> AnchorKeys:
    return AnchorKeys.generate(n_genome=3, n_halt=2)


@pytest.mark.req("GOV-1")
def test_genome_needs_threshold_and_validity_window(keys: AnchorKeys) -> None:
    anchor = anchor_from_keys(keys, "ACME", 2, "http://x", halt_threshold=1)
    v = Verifier(anchor)
    now = 1_796_000_000
    g = default_genome(now)
    assert v.genome(sign_genome(g, keys.genome[:2]), now).version == 1
    with pytest.raises(VerificationError):
        v.genome(sign_genome(g, keys.genome[:1]), now)
    with pytest.raises(VerificationError):
        v.genome(sign_genome(g, keys.genome[:2]), g.expires_at)
    with pytest.raises(VerificationError):
        v.genome(sign_genome(g, keys.genome[:2]), g.not_before - 1)
    # signatures by unknown keys do not count
    stranger = SigningKey.generate()
    with pytest.raises(VerificationError):
        v.genome(sign_genome(g, [keys.genome[0], stranger]), now)


@pytest.mark.req("GOV-1")
def test_duplicate_signer_rejected_and_offline_combination(keys: AnchorKeys) -> None:
    anchor = anchor_from_keys(keys, "ACME", 2, "http://x")
    v = Verifier(anchor)
    now = 1_796_000_000
    g = default_genome(now)
    one = sign_genome(g, [keys.genome[0]])
    dup = SignedObject(kind="genome", body=one.body, sigs=[one.sigs[0], one.sigs[0]])
    with pytest.raises(VerificationError):
        v.genome(dup, now)
    two = combine([one, sign_genome(g, [keys.genome[2]])])
    assert v.genome(two, now).version == 1


@pytest.mark.req("GOV-8")
def test_resume_needs_genome_threshold_halt_needs_halt_keys(keys: AnchorKeys) -> None:
    anchor = anchor_from_keys(keys, "ACME", 2, "http://x", halt_threshold=1)
    v = Verifier(anchor)
    halt = sign_halt(make_halt(HaltScope(all=True), False, "drill", 1), [keys.halt[0]])
    assert v.halt(halt).scope.all
    with pytest.raises(VerificationError):
        v.halt(sign_halt(make_halt(HaltScope(all=True), False, "x", 1), [keys.genome[0]]))
    with pytest.raises(VerificationError):
        v.resume(sign_resume("halt-1", [keys.genome[0]], 1))
    with pytest.raises(VerificationError):
        v.resume(sign_resume("halt-1", keys.halt, 1))
    assert v.resume(sign_resume("halt-1", keys.genome[:2], 1)).halt_id == "halt-1"


@pytest.mark.req("GOV-9", "GOV-7", "HIV-3")
def test_certificate_lifetime_revocation_and_ribosome_signatures(keys: AnchorKeys) -> None:
    anchor = anchor_from_keys(keys, "ACME", 2, "http://x")
    v = Verifier(anchor)
    clock = ManualClock()
    ca = CertificateAuthority(keys.ca, clock)
    sk, kx = SigningKey.generate(), KxKey.generate()
    cert = ca.issue_certificate(host_id="h", host_kind="server", role="r", principal_id="p",
                                sign_key=PublicKey.ed25519(sk.public_raw()),
                                kx_key=PublicKey.x25519(kx.public_raw()), lifetime_s=3600)
    c = v.certificate(cert, clock())
    assert c.ribosome_id == "r-" + sk.kid
    with pytest.raises(VerificationError):
        v.certificate(cert, clock(), max_lifetime_s=60)
    with pytest.raises(VerificationError):
        v.certificate(cert, clock(), revoked=[c.serial])
    with pytest.raises(VerificationError):
        v.certificate(cert, clock() + 3600)
    msg = sign_object("fact", {"x": 1}, [sk], cert=cert)
    body, signer = v.ribosome_signed(msg, "fact", clock())
    assert body == {"x": 1} and signer.ribosome_id == c.ribosome_id
    impostor = SigningKey.generate()
    forged = sign_object("fact", {"x": 1}, [impostor], cert=cert)
    with pytest.raises(VerificationError):
        v.ribosome_signed(forged, "fact", clock())
    # a certificate signed by a non-CA key is rejected
    rogue = CertificateAuthority(SigningKey.generate(), clock).issue_certificate(
        host_id="h", host_kind="server", role="r", principal_id="p",
        sign_key=PublicKey.ed25519(sk.public_raw()), kx_key=PublicKey.x25519(kx.public_raw()),
        lifetime_s=3600)
    with pytest.raises(VerificationError):
        v.certificate(rogue, clock())


def test_public_key_kid_must_match() -> None:
    k = SigningKey.generate()
    pk = PublicKey.ed25519(k.public_raw())
    with pytest.raises(ValueError):
        PublicKey.model_validate({**pk.dump(), "kid": "0" * 16})
    assert Signature(kid=pk.kid, sig=b64u(b"x")).kid == pk.kid
    assert ed25519_verify(k.public_raw(), k.sign(b"m"), b"m")
