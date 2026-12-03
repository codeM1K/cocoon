# RIB-LCM-011 — Life Cycle and Configuration Management Plan

| Field | Value |
| --- | --- |
| Document ID | RIB-LCM-011 |
| Structured after | ISO/IEC/IEEE 12207:2017, ISO/IEC/IEEE 15288:2023, ISO/IEC 5338:2023, ISO 10007:2017 |
| Baseline | Allocated 0.1.0 |

## 1 Life cycle model

Incremental, following the four pilot phases of RIB-CON-001 §8. Each increment passes through the
technical processes below and ends at a product baseline tag.

## 2 Process tailoring (ISO/IEC/IEEE 12207:2017 technical processes)

| Process | Applied | Output in this repository |
| --- | --- | --- |
| Business or mission analysis | Yes | RIB-CON-001 |
| Stakeholder needs and requirements definition | Yes | RIB-OPS-002, RIB-STR-003 |
| System/software requirements definition | Yes | RIB-SRS-004, RIB-QR-009 |
| Architecture definition | Yes | RIB-AD-005, ADRs |
| Design definition | Yes | RIB-ICD-006, module docstrings |
| System analysis | Partly | RIB-SEC-007, RIB-AIR-008 |
| Implementation | Yes | `src/ribosome` |
| Integration | Yes | `tests/integration`, `tests/system` |
| Verification | Yes | RIB-VVP-010, test suite, RIB-RTM-012 |
| Transition | Pilot | CLI enrolment and declaration manifest |
| Validation | Pilot | RIB-VVP-010 §8 |
| Operation, maintenance | Pilot | Genome release process §7 |
| Disposal | Yes | Apoptosis with wipe (LC-3) |

Agreement and organisational project-enabling processes are out of scope for the reference
implementation.

## 3 AI-specific life cycle activities (ISO/IEC 5338:2023)

| Activity | Measure |
| --- | --- |
| Model provenance | Models are allow-listed in the Genome by name and, when distributed through the hive, by SHA-256 |
| Model change | A model change is a Genome change and follows §7 |
| Continuous validation | Acceptance rate, Brier score and incidents per class are tracked in the ledger |
| Retirement | Removing a model from the Genome stops its use at the next Genome |

## 4 Configuration items

| CI | Identifier |
| --- | --- |
| Documents | Document ID and baseline version (RIB-DOC-000) |
| Source | Git commit; package version in `pyproject.toml` (SemVer) |
| Genome | `genome_id`, `version` |
| Trust anchor | Fingerprint |
| Models and binaries | Name and SHA-256 |

## 5 Baselines

Functional, allocated and product baselines as in RIB-DOC-000 §5. A baseline is created by a signed
or annotated git tag after the verification criteria of RIB-VVP-010 §8 are met.

## 6 Change control

1. A change request names the requirement, document or component affected.
2. The impact is assessed against the traceability matrix (RIB-RTM-012).
3. Changes to authority, sight or injection controls need a security review recorded in the change.
4. Documents and code change in the same commit; the matrix is regenerated.

## 7 Genome release process

1. The operator drafts the Genome body (`examples/genome.json` is the template).
2. The DPO reviews `privacy` and `purpose`; the security lead reviews `action_classes` and `artifacts`.
3. M key holders sign offline (`ribosome gov sign`); signatures are combined.
4. The operator publishes the signed Genome (`publish_genome`); ribosomes fetch it and the hive relays it.
5. The previous Genome expires on its own schedule; rollback is impossible by design (GOV-6).

## 8 Key ceremony

Key holders generate keys on their own machines (`ribosome gov keygen`), send public keys to the
operator, who assembles the anchor (`ribosome gov anchor`) and publishes its fingerprint through a
second channel. Private anchor keys never reach the governance host.
