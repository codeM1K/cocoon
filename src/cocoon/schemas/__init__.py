"""Strict schemas for every object crossing a component boundary (COC-ICD-006)."""

from cocoon.schemas.common import SignedObject

SignedObject.model_rebuild()

__all__ = ["SignedObject"]
