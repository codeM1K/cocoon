# ADR-0007 — Raising authority needs more signatures than lowering it

Status: Accepted · Date: 2026-12-02

## Context
An emergency stop must be fast; a policy takeover must be hard.

## Decision
Objects that raise authority (Genome, resume) need M-of-N Genome-key signatures; objects that lower it
(halt, revocation) need fewer; local reductions (pause, lowering sight, demotion) need none.

## Consequences
A stolen halt key can only stop work (denial of service), never start or widen it.
