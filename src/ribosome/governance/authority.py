"""Key ceremony, anchor assembly, Genome/halt/resume signing and the certificate authority.

Anchor private keys (Genome, halt) belong to key holders and are expected to stay offline; this
module signs with whatever keys it is handed (RIB-SEC-007 §4).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from ribosome.clock import Clock, system_clock
from ribosome.crypto import SigningKey, canonical, random_id, sha256_hex
from ribosome.schemas.common import PublicKey, SignedObject, Tier
from ribosome.schemas.governance import (
    Certificate,
    Genome,
    HaltOrder,
    HaltScope,
    ResumeOrder,
    RevocationList,
    Seed,
    TrustAnchor,
)
from ribosome.signing import sign_object


@dataclass
class AnchorKeys:
    """All anchor private keys. Only tests and demos hold them in one place."""

    genome: list[SigningKey]
    halt: list[SigningKey]
    ca: SigningKey
    ledger: SigningKey

    @classmethod
    def generate(cls, n_genome: int = 3, n_halt: int = 1) -> AnchorKeys:
        return cls(
            genome=[SigningKey.generate() for _ in range(n_genome)],
            halt=[SigningKey.generate() for _ in range(n_halt)],
            ca=SigningKey.generate(),
            ledger=SigningKey.generate(),
        )


def pub(key: SigningKey) -> PublicKey:
    return PublicKey.ed25519(key.public_raw())


def build_anchor(
    enterprise: str,
    genome_keys: Sequence[PublicKey],
    genome_threshold: int,
    halt_keys: Sequence[PublicKey],
    halt_threshold: int,
    ca_keys: Sequence[PublicKey],
    ledger_keys: Sequence[PublicKey],
    governance_url: str,
) -> TrustAnchor:
    return TrustAnchor(
        anchor_version=1,
        enterprise=enterprise,
        genome_keys=list(genome_keys),
        genome_threshold=genome_threshold,
        halt_keys=list(halt_keys),
        halt_threshold=halt_threshold,
        ca_keys=list(ca_keys),
        ledger_keys=list(ledger_keys),
        governance_url=governance_url,
    )


def anchor_from_keys(keys: AnchorKeys, enterprise: str, genome_threshold: int,
                     governance_url: str, halt_threshold: int = 1) -> TrustAnchor:
    return build_anchor(
        enterprise,
        [pub(k) for k in keys.genome], genome_threshold,
        [pub(k) for k in keys.halt], halt_threshold,
        [pub(keys.ca)], [pub(keys.ledger)], governance_url,
    )


def anchor_fingerprint(anchor: TrustAnchor) -> str:
    """Hex SHA-256 of the canonical anchor; compared out of band before enrolment."""
    return sha256_hex(canonical(anchor.dump()))


def sign_genome(genome: Genome, keys: Sequence[SigningKey]) -> SignedObject:
    return sign_object("genome", genome, keys)


def make_halt(scope: HaltScope, wipe: bool, reason: str, now: int) -> HaltOrder:
    return HaltOrder(halt_id="halt-" + random_id(8), issued_at=now, scope=scope, wipe=wipe,
                     reason=reason)


def sign_halt(order: HaltOrder, keys: Sequence[SigningKey]) -> SignedObject:
    return sign_object("halt_order", order, keys)


def sign_resume(halt_id: str, keys: Sequence[SigningKey], now: int) -> SignedObject:
    order = ResumeOrder(resume_id="resume-" + random_id(8), halt_id=halt_id, issued_at=now)
    return sign_object("resume_order", order, keys)


class CertificateAuthority:
    """Issues certificates, Seeds and revocation lists with a CA key of the anchor (GOV-9)."""

    def __init__(self, key: SigningKey, clock: Clock = system_clock) -> None:
        self.key = key
        self.clock = clock

    def issue_certificate(
        self,
        *,
        host_id: str,
        host_kind: str,
        role: str,
        principal_id: str,
        sign_key: PublicKey,
        kx_key: PublicKey,
        lifetime_s: int,
        clearance: Tier | None = None,
        serves_inference: bool = False,
    ) -> SignedObject:
        now = self.clock()
        cert = Certificate.model_validate({
            "serial": random_id(8),
            "ribosome_id": "r-" + sign_key.kid,
            "host_id": host_id,
            "host_kind": host_kind,
            "role": role,
            "principal_id": principal_id,
            "sign_key": sign_key.dump(),
            "kx_key": kx_key.dump(),
            "clearance": clearance,
            "serves_inference": serves_inference,
            "issued_at": now,
            "expires_at": now + lifetime_s,
        })
        return sign_object("certificate", cert, [self.key])

    def renew(self, cert: Certificate, lifetime_s: int) -> SignedObject:
        return self.issue_certificate(
            host_id=cert.host_id, host_kind=cert.host_kind, role=cert.role,
            principal_id=cert.principal_id, sign_key=cert.sign_key, kx_key=cert.kx_key,
            lifetime_s=lifetime_s, clearance=cert.clearance,
            serves_inference=cert.serves_inference,
        )

    def issue_seed(self, seed: Seed) -> SignedObject:
        return sign_object("seed", seed, [self.key])

    def issue_revocations(self, seq: int, serials: Sequence[str]) -> SignedObject:
        rl = RevocationList(seq=seq, issued_at=self.clock(), revoked_serials=sorted(set(serials)))
        return sign_object("revocation_list", rl, [self.key])
