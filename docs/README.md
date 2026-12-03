# Ribosome — Documentation Set

| Field | Value |
| --- | --- |
| Document ID | RIB-DOC-000 |
| Title | Documentation map and conformance statement |
| Baseline | 0.1.0 (functional and allocated baseline, 2026-12-02) |
| Status | Released for implementation |

## 1 Purpose

This map lists every information item that specifies, justifies and verifies the Ribosome reference
implementation, and states which international standard shaped each item. Read the concept baseline
first, then the requirements, then the architecture.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/docs-map-dark.svg">
  <img src="diagrams/docs-map-light.svg" alt="Documentation map: concept, OpsCon, StRS, SRS and the documents derived from it" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/docs-map.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

Every diagram in the set is made with Archify; the [diagram index](diagrams/README.md) lists them
with their sources.

**Reading paths.**

| If you are… | Read |
| --- | --- |
| New to Ribosome | Concept baseline → OpsCon → the README's *How it works* |
| Assessing security | Security & privacy (threats T1–T20, residual risks) → AI risk → test reports TR-014 to TR-016 |
| Deploying it | Interface control §6 and §10 → TR-015 §6 (deployment notes) → TR-016 (multi-host) |
| Choosing a reader model | TR-013, sections 4.5 and 6 |
| Checking what is verified | V&V plan §10 → traceability matrix → the test reports |

## 2 Information items

| ID | Title | File | Structured after |
| --- | --- | --- | --- |
| RIB-CON-001 | Concept baseline (informative) | [00-concept-baseline.md](00-concept-baseline.md) | — |
| RIB-OPS-002 | Operational Concept (OpsCon) | [01-opscon.md](01-opscon.md) | ISO/IEC/IEEE 29148:2018 |
| RIB-STR-003 | Stakeholder Requirements Specification (StRS) | [02-strs.md](02-strs.md) | ISO/IEC/IEEE 29148:2018 |
| RIB-SRS-004 | Software Requirements Specification (SRS) | [03-srs.md](03-srs.md) | ISO/IEC/IEEE 29148:2018 |
| RIB-AD-005 | Architecture Description | [04-architecture-description.md](04-architecture-description.md) | ISO/IEC/IEEE 42010:2022 |
| RIB-ICD-006 | Interface Control Document | [05-interface-control.md](05-interface-control.md) | ISO/IEC/IEEE 29148:2018 (interface requirements) |
| RIB-SEC-007 | Security and Privacy Specification | [06-security-privacy.md](06-security-privacy.md) | ISO/IEC 27001:2022, ISO/IEC 27002:2022, ISO/IEC 27005:2022, ISO/IEC 29100 |
| RIB-AIR-008 | AI Risk and Impact Assessment | [07-ai-risk-impact.md](07-ai-risk-impact.md) | ISO/IEC 23894:2023, ISO/IEC 42001:2023, ISO/IEC 22989:2022 |
| RIB-QR-009 | Quality Requirements | [08-quality-requirements.md](08-quality-requirements.md) | ISO/IEC 25010:2023 |
| RIB-VVP-010 | Verification and Validation Plan | [09-verification-plan.md](09-verification-plan.md) | ISO/IEC/IEEE 29119-3:2021 |
| RIB-LCM-011 | Life Cycle and Configuration Management Plan | [10-lifecycle-cm.md](10-lifecycle-cm.md) | ISO/IEC/IEEE 12207:2017, ISO/IEC/IEEE 15288:2023, ISO/IEC 5338:2023, ISO 10007:2017 |
| RIB-RTM-012 | Requirements Traceability Matrix (generated) | [11-traceability-matrix.md](11-traceability-matrix.md) | ISO/IEC/IEEE 29148:2018 (traceability) |
| RIB-TR-013 | Reader Model Evaluation Report | [12-reader-model-evaluation.md](12-reader-model-evaluation.md) | ISO/IEC/IEEE 29119-3:2021 (test completion report) |
| RIB-TR-014 | Linux Verification Report | [13-linux-verification.md](13-linux-verification.md) | ISO/IEC/IEEE 29119-3:2021 (test completion report) |
| RIB-TR-015 | Service Deployment Verification Report | [14-service-deployment.md](14-service-deployment.md) | ISO/IEC/IEEE 29119-3:2021 (test completion report) |
| RIB-TR-016 | Multi-Host Pilot Report | [15-multi-host-pilot.md](15-multi-host-pilot.md) | ISO/IEC/IEEE 29119-3:2021 (test completion report) |
| RIB-TR-018 | First Graduation Report (in progress) | [16-first-graduation.md](16-first-graduation.md) | ISO/IEC/IEEE 29119-3:2021 (test status report) |
| RIB-GLO-017 | Glossary | [glossary.md](glossary.md) | ISO/IEC 22989:2022, ISO/IEC/IEEE 24765:2017 |
| RIB-ADR-* | Architecture decision records | [adr/](adr/) | ISO/IEC/IEEE 42010:2022 (decisions and rationale) |

## 3 Conformance statement

The information items follow the content outlines of the standards named above. That is a
structural choice, not a certification claim: conformity to any of these standards can only be
established by an assessment of the organisation that operates the system. Where this set says a
control "addresses" an ISO/IEC 27001:2022 Annex A control, it means the software provides a
technical measure that an operator can use as evidence for that control.

## 4 Verbal forms

Requirements use the verbal forms of ISO/IEC Directives Part 2 together with the RFC 2119 / RFC 8174
key words, which coincide for this set:

| Form | Meaning |
| --- | --- |
| SHALL / SHALL NOT | Requirement; non-conformance is a defect |
| SHOULD / SHOULD NOT | Recommendation; deviation needs a recorded rationale |
| MAY | Permission |
| CAN | Possibility or capability, never a requirement |

## 5 Baselines

| Baseline | Content | Identifier |
| --- | --- | --- |
| Functional | RIB-OPS-002, RIB-STR-003, RIB-SRS-004, RIB-QR-009 | `baseline/functional-0.1.0` |
| Allocated | RIB-AD-005, RIB-ICD-006, RIB-SEC-007, RIB-AIR-008 | `baseline/allocated-0.1.0` |
| Product | Source tree, test suite, RIB-RTM-012 | git tag `v0.1.0` |

Changes to a released baseline follow the change-control process in RIB-LCM-011 §6.
