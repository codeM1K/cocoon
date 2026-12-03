# RIB-QR-009 — Quality Requirements

| Field | Value |
| --- | --- |
| Document ID | RIB-QR-009 |
| Structured after | ISO/IEC 25010:2023 product quality model |
| Baseline | Functional 0.1.0 |

Each quality requirement names its ISO/IEC 25010:2023 characteristic and sub-characteristic, a
measure, a target and the verification method.

| ID | Characteristic / sub-characteristic | Requirement | Measure | Target | V |
| --- | --- | --- | --- | --- | --- |
| QR-01 | Functional suitability / correctness | Every SRS requirement with method T is covered by at least one passing test. | Covered T-requirements ÷ all T-requirements | 100% | T (RTM) |
| QR-02 | Performance efficiency / time behaviour | A halt reaches every ribosome in a 10-node in-process hive and blocks actions. | Time from issue to last block | ≤ 5 s | T |
| QR-03 | Performance efficiency / resource utilisation | Idle ribosome process resident memory. | RSS after 3 cycles, stub models | ≤ 200 MB | T |
| QR-04 | Compatibility / interoperability | ArchiMate export is well-formed and uses only ArchiMate 3 types. | Structural check | Pass | T |
| QR-05 | Interaction capability / user error protection | Every state-changing Mirror form requires an explicit submit and a CSRF token; approvals need the passphrase. | Inspection and tests | Pass | T |
| QR-06 | Reliability / fault tolerance | A ribosome keeps working while the governance plane is unreachable, at rung cap 1 after expiry. | Scenario OS-10 | Pass | T |
| QR-07 | Reliability / recoverability | Halted state and local demotions survive a restart. | Restart test | Pass | T |
| QR-08 | Security / confidentiality | No S1–S3 content in published facts, ledger events, audit export. | Scan of outputs in the end-to-end test | 0 occurrences | T |
| QR-09 | Security / integrity | Any tampering with a signed object or audit entry is detected. | Mutation tests | 100% detected | T |
| QR-10 | Security / non-repudiation | Every executed action has a hash-chained audit entry and, when approved, a principal-signed approval. | End-to-end test | Pass | T |
| QR-11 | Security / resistance | Injection suite with a compliant model causes zero unapproved actions. | Suite result | 0 | T |
| QR-12 | Maintainability / analysability | Static analysis clean: ruff and mypy strict. | Findings | 0 | A |
| QR-13 | Maintainability / testability | Line coverage of `src/ribosome` by the test suite. | Coverage | ≥ 80% (target) | A |
| QR-14 | Flexibility / adaptability | Runs on Windows 11 and Linux with CPython ≥ 3.11. | Test run per platform | Pass on Windows; Linux in pilot | T, D |
| QR-15 | Safety / fail safe | Any failure to verify authority results in less authority, never more. | Negative tests on Genome, grants, approvals, orders | Pass | T |
| QR-16 | Safety / operational constraint | No action executes outside its class envelope without approval. | Gateway tests | Pass | T |
