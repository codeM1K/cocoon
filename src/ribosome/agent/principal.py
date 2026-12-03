"""The principal's signing operations. They need the principal's passphrase (CRY-4).

In production these run in a separate signer (CLI or hardware token) rather than in the ribosome
process (RIB-SEC-007 RR-2); the functions are the same either way.
"""

from __future__ import annotations

from pathlib import Path

from ribosome.crypto import SigningKey, random_id
from ribosome.keys import PRINCIPAL_LABEL, load_sealed_key
from ribosome.schemas.common import SignedObject
from ribosome.schemas.governance import ActionApproval, PrincipalApproval, SightGrant, SightSource
from ribosome.signing import sign_object

ACTION_APPROVAL_LIFETIME_S = 3600


def load_principal_key(home: Path, passphrase: str) -> SigningKey:
    return load_sealed_key(home / "keys" / "principal.key", passphrase, PRINCIPAL_LABEL)


def sign_sight_grant(key: SigningKey, ribosome_id: str, sources: list[SightSource],
                     now: int) -> SignedObject:
    grant = SightGrant(grant_id="sg-" + random_id(8), ribosome_id=ribosome_id, issued_at=now,
                       sources=sources)
    return sign_object("sight_grant", grant, [key])


def sign_action_approval(key: SigningKey, ribosome_id: str, action_id: str, action_class: str,
                         params_digest: str, now: int) -> SignedObject:
    a = ActionApproval(approval_id="aa-" + random_id(8), ribosome_id=ribosome_id,
                       action_id=action_id, action_class=action_class,
                       params_digest=params_digest, issued_at=now,
                       expires_at=now + ACTION_APPROVAL_LIFETIME_S)
    return sign_object("action_approval", a, [key])


def sign_promotion(key: SigningKey, ribosome_id: str, action_class: str, rung: int,
                   now: int) -> SignedObject:
    a = PrincipalApproval(approval_id="pa-" + random_id(8), ribosome_id=ribosome_id,
                          action_class=action_class, rung=rung, issued_at=now)
    return sign_object("principal_approval", a, [key])
