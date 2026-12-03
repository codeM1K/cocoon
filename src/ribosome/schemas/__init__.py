"""Strict schemas for every object crossing a component boundary (RIB-ICD-006)."""

from ribosome.schemas.common import SignedObject

SignedObject.model_rebuild()

__all__ = ["SignedObject"]
