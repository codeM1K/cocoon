# ADR-0005 — Encrypted SQLite store with crypto-shredding

Status: Accepted · Date: 2026-12-02

## Context
Observations at S1–S3 are personal data held on the host. They must be deletable individually and
destroyable at once on apoptosis, on SSDs where overwriting is unreliable.

## Decision
SQLite with every record body encrypted by AES-256-GCM under a 32-byte store key, with the record id
and kind as associated data. The store key is protected by DPAPI on Windows and by an owner-only
file on POSIX. `PRAGMA secure_delete=ON`. Wipe destroys the key first, then the files.

## Consequences
Destroying the key makes all records unrecoverable regardless of storage media. A TPM-sealed key is
a future improvement (RR-1).
