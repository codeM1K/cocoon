"""Signing and verification of signed objects (RIB-ICD-006 §2; GOV-1, GOV-8, GOV-9, HIV-3).

Every verifier raises :class:`VerificationError` on any failure. Nothing here returns a boolean
that a caller could forget to check.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any, TypeVar

from ribosome.crypto import SigningKey, b64u, ed25519_verify, signature_input, unb64u
from ribosome.errors import VerificationError
from ribosome.schemas.common import Model, PublicKey, Signature, SignedObject
from ribosome.schemas.governance import (
    ActionApproval,
    Certificate,
    Genome,
    HaltOrder,
    PrincipalApproval,
    ResumeOrder,
    RevocationList,
    RungGrant,
    Seed,
    SightGrant,
    TrustAnchor,
)

M = TypeVar("M", bound=Model)


def sign_object(
    kind: str,
    body: Model | dict[str, Any],
    keys: Sequence[SigningKey],
    cert: SignedObject | None = None,
) -> SignedObject:
    """Sign ``body`` as ``kind`` with every key in ``keys``."""
    if not keys:
        raise ValueError("at least one signing key is required")
    data = body.dump() if isinstance(body, Model) else body
    msg = signature_input(kind, data)
    sigs = [Signature(kid=k.kid, sig=b64u(k.sign(msg))) for k in keys]
    return SignedObject(kind=kind, body=data, sigs=sigs, cert=cert)


def combine(objects: Iterable[SignedObject]) -> SignedObject:
    """Merge detached signatures made separately over the same kind and body (offline signing)."""
    objs = list(objects)
    if not objs:
        raise ValueError("nothing to combine")
    first = objs[0]
    sigs: dict[str, Signature] = {}
    for o in objs:
        if o.kind != first.kind or o.body != first.body:
            raise VerificationError("cannot combine signatures over different objects")
        for s in o.sigs:
            sigs.setdefault(s.kid, s)
    return SignedObject(kind=first.kind, body=first.body, sigs=list(sigs.values()), cert=first.cert)


def verify_threshold(
    obj: SignedObject, kind: str, keys: Sequence[PublicKey], threshold: int
) -> dict[str, Any]:
    """Check ``obj`` is of ``kind`` and has ≥ ``threshold`` valid signatures from distinct ``keys``.

    Signatures by keys outside ``keys`` are ignored. A signature by an authorised key that does not
    verify is treated as tampering and rejects the object.
    """
    if obj.kind != kind:
        raise VerificationError(f"expected kind {kind!r}, got {obj.kind!r}")
    if threshold < 1:
        raise VerificationError("threshold must be at least 1")
    authorised = {k.kid: k for k in keys if k.alg == "Ed25519"}
    msg = signature_input(kind, obj.body)
    seen: set[str] = set()
    valid = 0
    for s in obj.sigs:
        if s.kid in seen:
            raise VerificationError("duplicate signer")
        seen.add(s.kid)
        key = authorised.get(s.kid)
        if key is None:
            continue
        if not ed25519_verify(key.raw(), unb64u(s.sig), msg):
            raise VerificationError(f"invalid signature by {s.kid}")
        valid += 1
    if valid < threshold:
        raise VerificationError(f"{valid} valid signature(s), {threshold} required for {kind}")
    return obj.body


def parse_body(model: type[M], body: dict[str, Any]) -> M:
    try:
        return model.model_validate(body)
    except Exception as exc:
        raise VerificationError(f"invalid {model.__name__}: {exc}") from exc


class Verifier:
    """Verifies objects against one trust anchor."""

    def __init__(self, anchor: TrustAnchor) -> None:
        self.anchor = anchor

    # Objects signed by anchor keys -----------------------------------------------------

    def genome_signatures(self, obj: SignedObject) -> Genome:
        """Threshold signatures only; the caller decides about the validity window."""
        a = self.anchor
        body = verify_threshold(obj, "genome", a.genome_keys, a.genome_threshold)
        return parse_body(Genome, body)

    def genome(self, obj: SignedObject, now: int) -> Genome:
        """GOV-1: threshold signatures and ``not_before ≤ now < expires_at``."""
        g = self.genome_signatures(obj)
        if not (g.not_before <= now < g.expires_at):
            raise VerificationError("genome is outside its validity window")
        return g

    def halt(self, obj: SignedObject) -> HaltOrder:
        a = self.anchor
        return parse_body(HaltOrder, verify_threshold(obj, "halt_order", a.halt_keys,
                                                      a.halt_threshold))

    def resume(self, obj: SignedObject) -> ResumeOrder:
        """GOV-8: a resume raises authority, so it needs the Genome threshold."""
        a = self.anchor
        return parse_body(ResumeOrder, verify_threshold(obj, "resume_order", a.genome_keys,
                                                        a.genome_threshold))

    def revocation_list(self, obj: SignedObject) -> RevocationList:
        return parse_body(RevocationList, verify_threshold(obj, "revocation_list",
                                                           self.anchor.ca_keys, 1))

    def rung_grant(self, obj: SignedObject) -> RungGrant:
        return parse_body(RungGrant, verify_threshold(obj, "rung_grant",
                                                      self.anchor.ledger_keys, 1))

    def seed(self, obj: SignedObject, ribosome_id: str) -> Seed:
        seed = parse_body(Seed, verify_threshold(obj, "seed", self.anchor.ca_keys, 1))
        if seed.ribosome_id != ribosome_id:
            raise VerificationError("seed is addressed to another ribosome")
        return seed

    def certificate(
        self,
        obj: SignedObject,
        now: int,
        revoked: Iterable[str] = (),
        max_lifetime_s: int | None = None,
    ) -> Certificate:
        """GOV-9, GOV-7: CA signature, validity window, lifetime bound, not revoked."""
        cert = parse_body(Certificate, verify_threshold(obj, "certificate",
                                                        self.anchor.ca_keys, 1))
        if not (cert.issued_at <= now < cert.expires_at):
            raise VerificationError("certificate is outside its validity window")
        if max_lifetime_s is not None and cert.expires_at - cert.issued_at > max_lifetime_s:
            raise VerificationError("certificate lifetime exceeds the Genome maximum")
        if cert.serial in set(revoked):
            raise VerificationError("certificate is revoked")
        return cert

    # Objects signed by a ribosome --------------------------------------------------------

    def ribosome_signed(
        self,
        obj: SignedObject,
        kind: str,
        now: int,
        revoked: Iterable[str] = (),
        max_lifetime_s: int | None = None,
    ) -> tuple[dict[str, Any], Certificate]:
        """HIV-3: the attached certificate is valid and its key signed the object."""
        if obj.cert is None:
            raise VerificationError("ribosome-signed object carries no certificate")
        cert = self.certificate(obj.cert, now, revoked, max_lifetime_s)
        body = verify_threshold(obj, kind, [cert.sign_key], 1)
        return body, cert

    # Objects signed by a principal -----------------------------------------------------

    @staticmethod
    def principal_signed(obj: SignedObject, kind: str, principal_key: PublicKey) -> dict[str, Any]:
        return verify_threshold(obj, kind, [principal_key], 1)

    def principal_approval(self, obj: SignedObject, key: PublicKey) -> PrincipalApproval:
        return parse_body(PrincipalApproval, self.principal_signed(obj, "principal_approval", key))

    def action_approval(self, obj: SignedObject, key: PublicKey) -> ActionApproval:
        return parse_body(ActionApproval, self.principal_signed(obj, "action_approval", key))

    def sight_grant(self, obj: SignedObject, key: PublicKey) -> SightGrant:
        return parse_body(SightGrant, self.principal_signed(obj, "sight_grant", key))
