# ADR-0002 — Single-writer state instead of consensus

Status: Accepted · Date: 2026-12-02

## Context
SAD v2.0 proposed Raft for policy, CRDTs for knowledge and BFT quarantine across laptops that sleep
and roam. Raft needs a stable voter set; BFT needs n ≥ 3f + 1 known members.

## Decision
Every piece of shared state has exactly one writer: policy is written by the Genome key holders,
grants by the ledger, facts about a host by that host's ribosome. Distribution is pull (governance API)
plus flooding of signed objects (hive). No agreement protocol exists anywhere.

## Consequences
No split-brain is possible because there is nothing to agree on. The governance plane is a single
logical authority; it needs conventional high availability, not consensus among agents.
