# ADR-0004 — Reader/planner split with a provenance lattice

Status: Accepted · Date: 2026-12-02

## Context
Any model that reads untrusted text can be instructed by it. Filtering text is unreliable.

## Decision
Follow the dual-LLM pattern (Willison, 2023) and the CaMeL design (Google DeepMind, 2025): a
quarantined reader with no tools turns content into schema-checked facts; the planner's model never
sees TAINTED text, only opaque references; every value carries a provenance level; the gateway
enforces per-parameter provenance minimums and forces approval for TAINTED parameters.

## Consequences
Injection can at worst corrupt TAINTED text shown to the principal, or DERIVED values that cannot
reach parameters requiring SYSTEM or TRUSTED provenance. Verified by a suite run against a model that
obeys every injected instruction (INJ-7).
