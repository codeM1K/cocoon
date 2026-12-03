"""Sight policy: what a ribosome may observe (SEE-1, SEE-4, SEE-5, SEE-7, LC-2)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePath

from ribosome.agent.audit import AuditLog
from ribosome.agent.state import AuthorityState
from ribosome.agent.store import LocalStore
from ribosome.errors import VerificationError
from ribosome.schemas.common import TIER_RANK, SignedObject, Tier, tier_min
from ribosome.schemas.governance import SightGrant, SightSource

# Built-in never-list (SEE-5). Patterns match the normalised, forward-slash path.
BUILTIN_NEVER: tuple[str, ...] = (
    "**/.ssh/**", "**/.ssh", "**/.gnupg/**", "**/.aws/**", "**/.azure/**", "**/.kube/**",
    "**/.docker/config.json", "**/.password-store/**", "**/.netrc", "**/.git-credentials",
    "**/.env", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.kdbx", "**/id_rsa*",
    "**/id_ecdsa*", "**/id_ed25519*", "**/keychains/**", "**/microsoft/credentials/**",
    "**/microsoft/protect/**", "**/microsoft/vault/**", "**/google/chrome/user data/**",
    "**/mozilla/firefox/**", "**/.mozilla/**", "**/.config/google-chrome/**",
    "**/library/application support/google/chrome/**", "**/cookies*",
)


def _norm_path(location: str) -> str:
    """Forward slashes, collapsed separators, lower case (case-insensitive matching is the
    conservative choice on every platform)."""
    p = location.replace("\\", "/")
    p = re.sub(r"/+", "/", p)
    return p.lower()


@lru_cache(maxsize=512)
def _glob_regex(pattern: str) -> re.Pattern[str]:
    pat = _norm_path(pattern)
    out = ""
    i = 0
    while i < len(pat):
        if pat.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pat.startswith("**", i):
            out += ".*"
            i += 2
        elif pat[i] == "*":
            out += "[^/]*"
            i += 1
        elif pat[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pat[i])
            i += 1
    return re.compile("^" + out + "$")


def is_never(location: str, extra: tuple[str, ...] = ()) -> bool:
    """True if ``location`` or any of its parents matches a never pattern."""
    path = _norm_path(location).rstrip("/")
    candidates = [path]
    parts = PurePath(path).parts
    for i in range(1, len(parts)):
        candidates.append("/".join(parts[: i + 1]).replace("//", "/"))
    for pattern in (*BUILTIN_NEVER, *extra):
        rx = _glob_regex(pattern)
        if any(rx.match(c) or rx.match("/" + c.lstrip("/")) for c in candidates):
            return True
    return False


@dataclass(frozen=True)
class EffectiveSource:
    source: SightSource
    tier: Tier


class SightPolicy:
    def __init__(self, state: AuthorityState, store: LocalStore, audit: AuditLog) -> None:
        self.state = state
        self.store = store
        self.audit = audit

    # grant (SEE-1) ----------------------------------------------------------------------

    def install_grant(self, obj: SignedObject) -> SightGrant:
        grant = self.state.verifier.sight_grant(obj, self.state.seed.who.principal_key)
        if grant.ribosome_id != self.state.ribosome_id:
            raise VerificationError("sight grant addressed to another ribosome")
        current = self.grant()
        if current is not None and grant.issued_at < current.issued_at:
            raise VerificationError("older sight grant refused")
        self.store.kv_set("sight_grant", obj.to_json())
        self.store.kv_set("sight_overrides", {})  # a new signed grant supersedes reductions
        self.audit.append("sight_granted", grant_id=grant.grant_id,
                          sources=[s.source_id for s in grant.sources])
        return grant

    def grant(self) -> SightGrant | None:
        raw = self.store.kv_get("sight_grant")
        if raw is None:
            return None
        try:
            return self.state.verifier.sight_grant(SignedObject.parse(raw),
                                                   self.state.seed.who.principal_key)
        except VerificationError:
            return None

    # reductions without signature (SEE-7) ------------------------------------------------

    def _overrides(self) -> dict[str, str | None]:
        o: dict[str, str | None] = self.store.kv_get("sight_overrides", {})
        return o

    def lower(self, source_id: str, tier: Tier | None) -> None:
        """Lower a source's tier, or remove it with ``tier=None``. Never raises a tier."""
        if tier is not None and tier not in TIER_RANK:
            raise ValueError(f"unknown tier {tier!r}")
        o = self._overrides()
        if source_id in o and o[source_id] is None:
            pass  # already removed; removal is final until a new signed grant
        elif tier is None:
            o[source_id] = None
        else:
            prev = o.get(source_id)
            o[source_id] = tier if prev is None else tier_min(tier, prev)
        self.store.kv_set("sight_overrides", o)
        self.audit.append("sight_lowered", source_id=source_id, tier=tier)

    # effective sources (SEE-4, SEE-5) ---------------------------------------------------

    def ceiling(self) -> Tier:
        g = self.state.held_genome()
        if g is None:
            return "S0"
        return g.sight_ceilings.get(self.state.cert.host_kind, "S0")

    def effective_sources(self) -> list[EffectiveSource]:
        grant = self.grant()
        if grant is None:
            return []  # LC-2: no sight grant, no sensor
        g = self.state.held_genome()
        extra = tuple(g.never_patterns) if g else ()
        overrides = self._overrides()
        out: list[EffectiveSource] = []
        for s in grant.sources:
            if s.source_id in overrides and overrides[s.source_id] is None:
                continue
            if s.kind != "system" and (is_never(s.location, extra)
                                       or is_never(os.path.realpath(s.location), extra)):
                self.audit.append("source_refused", source_id=s.source_id, reason="never_list")
                continue
            tiers: list[str] = [s.tier, self.state.seed.bounds.sight_max, self.ceiling()]
            ov = overrides.get(s.source_id)
            if ov is not None:
                if ov not in TIER_RANK:
                    continue  # an unreadable override removes the source (fail toward less)
                tiers.append(ov)
            out.append(EffectiveSource(s, tier_min(*tiers)))
        return out
