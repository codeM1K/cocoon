"""Provenance lattice and the untrusted-content type (RIB-SRS-004 §2.2; INJ-1, INJ-4, INJ-6).

``UntrustedContent`` deliberately is not a ``str``: it cannot be concatenated into a prompt or a
parameter by accident. Only the reader unwraps it.
"""

from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from enum import IntEnum
from typing import Any

from ribosome.errors import InjectionGuardError


class Provenance(IntEnum):
    TAINTED = 0
    DERIVED = 1
    SYSTEM = 2
    TRUSTED = 3

    @classmethod
    def parse(cls, name: str) -> Provenance:
        return cls[name]


@dataclass(frozen=True)
class PV:
    """A value with its provenance, and the fact field it came from when not TRUSTED."""

    value: Any
    prov: Provenance
    ref: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {"v": self.value, "p": self.prov.name, "ref": self.ref}

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> PV:
        return cls(d["v"], Provenance[d["p"]], d.get("ref"))


def trusted(value: Any) -> PV:
    return PV(value, Provenance.TRUSTED)


def lowest(*levels: Provenance) -> Provenance:
    return min(levels) if levels else Provenance.TRUSTED


class UntrustedContent:
    """Raw content read from a source the principal does not control (email, code, logs, peers).

    It has no ``__str__`` that yields the text, no ``__add__`` and no ``__format__``: the only way
    to the text is :meth:`reveal_to_reader`, which only the reader calls.
    """

    __slots__ = ("_text", "source_id", "tier")

    def __init__(self, text: str, source_id: str, tier: str) -> None:
        self._text = text
        self.source_id = source_id
        self.tier = tier

    def reveal_to_reader(self) -> str:
        return self._text

    def __len__(self) -> int:
        return len(self._text)

    def __repr__(self) -> str:
        return f"UntrustedContent(source={self.source_id!r}, tier={self.tier!r}, len={len(self)})"

    def __str__(self) -> str:
        return repr(self)

    def __format__(self, spec: str) -> str:
        return repr(self)


def assert_no_untrusted(obj: Any, where: str) -> None:
    """Raise if ``UntrustedContent`` appears anywhere inside ``obj`` (INJ-1)."""
    stack = [obj]
    seen = 0
    while stack:
        cur = stack.pop()
        seen += 1
        if seen > 100_000:
            raise InjectionGuardError(f"{where}: input too deep to check")
        if isinstance(cur, UntrustedContent):
            raise InjectionGuardError(f"{where} received untrusted content")
        if isinstance(cur, dict):
            stack.extend(cur.keys())
            stack.extend(cur.values())
        elif isinstance(cur, list | tuple | set | frozenset):
            stack.extend(cur)
        elif isinstance(cur, PV):
            stack.append(cur.value)
        elif is_dataclass(cur) and not isinstance(cur, type):
            stack.extend(getattr(cur, f.name) for f in fields(cur))
