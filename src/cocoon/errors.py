"""Exception hierarchy. Every verification failure is an explicit exception, never a False."""


class CocoonError(Exception):
    """Base class for all Cocoon errors."""


class VerificationError(CocoonError):
    """A signature, certificate, threshold, validity window or schema check failed."""


class PolicyError(CocoonError):
    """A request violates policy (sight, rung, provenance, envelope)."""


class InjectionGuardError(PolicyError):
    """Untrusted content reached a component that must never see it (INJ-1)."""


class HaltedError(PolicyError):
    """The cocoon is halted or paused and refuses actions (GOV-2)."""


class StoreError(CocoonError):
    """Local store failure (decryption, missing record)."""


class SourceError(CocoonError):
    """A granted source cannot be read. ``code`` says why; it is a fixed identifier, never
    text from the source, so it may be audited (AUD-3)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code
