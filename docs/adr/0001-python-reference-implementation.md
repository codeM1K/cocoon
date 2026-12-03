# ADR-0001 — Python reference implementation

Status: Accepted · Date: 2026-12-02

## Context
The concept asks for a memory-safe action gateway, portability across Windows and Linux, and fast
iteration through four pilot phases. The development host is Windows 11 with CPython 3.14.

## Decision
Implement the whole reference system in CPython (≥ 3.11) with three dependencies: `cryptography`
(primitives), `pydantic` (strict schemas), `psutil` (host metadata). Use the standard library for HTTP,
asyncio TCP, SQLite and TOML.

## Consequences
Memory safety comes from the language. Performance is adequate for a per-host agent. A later
production gateway MAY be rewritten in Rust behind the same interfaces (RIB-ICD-006).
