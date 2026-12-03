# RIB-STR-003 — Stakeholder Requirements Specification (StRS)

| Field | Value |
| --- | --- |
| Document ID | RIB-STR-003 |
| Structured after | ISO/IEC/IEEE 29148:2018, StRS information item |
| Baseline | Functional 0.1.0 |
| Parents | RIB-CON-001, RIB-OPS-002 |

## 1 Stakeholders and concerns

| ID | Stakeholder | Principal concerns |
| --- | --- | --- |
| SH-1 | Principal (person) | Control over what is seen; usefulness; no surveillance; ability to stop it |
| SH-2 | Principal (service owner) | Service stability; reversible changes; accurate discovery |
| SH-3 | Enterprise architect | Current baseline; gap analysis tied to the target and motivation |
| SH-4 | Genome and halt key holders | Authority cannot be taken over; emergency stop works |
| SH-5 | Governance operator | Enrolment, revocation, availability without being on the critical path |
| SH-6 | Security operations | Agent is declared, auditable, not exploitable as an implant |
| SH-7 | Data protection officer | Data minimisation, retention, DPIA inputs, data subject rights |
| SH-8 | Employee representatives | Purpose limitation; no individual performance evaluation |
| SH-9 | Platform team | Compute hosts not overloaded; no payload retention obligations |
| SH-10 | Developers and maintainers | Testable, traceable, maintainable reference implementation |

## 2 Stakeholder needs

Each need is a stakeholder-level requirement. The SRS (RIB-SRS-004) refines each into verifiable
system requirements; the trace is given in its column "Source".

| ID | Need (the stakeholders need …) | Stakeholders | Concept source |
| --- | --- | --- | --- |
| STK-01 | … a single human-held authority that alone can change policy, raise trust or resume a halted hive. | SH-4, SH-5 | P6 |
| STK-02 | … an emergency stop that reaches every reachable ribosome quickly and survives restarts. | SH-4, SH-6 | P6, P9 |
| STK-03 | … ribosomes to lose authority, never gain it, when they cannot reach the governance plane. | SH-4, SH-1 | P9 |
| STK-04 | … every observation to be limited to what the principal granted, under enterprise ceilings. | SH-1, SH-7 | P3 |
| STK-05 | … per-person data never to leave the host except as encrypted inference to a cleared compute host. | SH-1, SH-7, SH-8 | P2, P3 |
| STK-06 | … to see, delete and stop everything their ribosome holds. | SH-1, SH-7 | P2 |
| STK-07 | … observed content never to change what a ribosome is allowed or asked to do. | SH-1, SH-2, SH-6 | P4 |
| STK-08 | … every action to pass one checkpoint that enforces trust, policy and provenance. | SH-2, SH-6 | P5 |
| STK-09 | … every autonomous action to be reversible and inside a declared envelope. | SH-2 | P5, P9 |
| STK-10 | … trust to be earned per action class from evidence and approved by the principal. | SH-1, SH-2 | P5 |
| STK-11 | … trust to drop automatically on incidents, expiry or inactivity. | SH-1, SH-2 | P5, P9 |
| STK-12 | … shared state with exactly one writer per fact, so no consensus is required. | SH-3, SH-10 | P8 |
| STK-13 | … only allow-listed, hash-verified models and binaries to run. | SH-6, SH-9 | P7 |
| STK-14 | … ribosome traffic to be authenticated, typed and resistant to replay and flooding. | SH-6 | P4, P7 |
| STK-15 | … ribosomes not to degrade the host's primary workload. | SH-1, SH-2 | P1 |
| STK-16 | … the agent to be declared and observable by security operations. | SH-6 | P7 |
| STK-17 | … a tamper-evident record of what each ribosome observed, proposed and did. | SH-6, SH-7 | P7 |
| STK-18 | … a current baseline architecture, exportable to standard EA tooling. | SH-3 | P1 |
| STK-19 | … gap analysis against an authored target, with motivation never inferred. | SH-3 | P1 |
| STK-20 | … role-level usage only above a minimum group size, never per person. | SH-3, SH-7, SH-8 | P2 |
| STK-21 | … proposals that state their expected effect and are measured afterwards. | SH-1, SH-3 | P1 |
| STK-22 | … a bounded number of proposals, so the ribosome never becomes noise. | SH-1 | P1 |
| STK-23 | … local stores to be encrypted and destroyable on command. | SH-1, SH-6, SH-7 | P3 |
| STK-24 | … a clear lifecycle state for each ribosome. | SH-1, SH-5 | P5 |
| STK-25 | … a reference implementation that runs on Windows and Linux in user space. | SH-10, SH-6 | P7 |

## 3 Stakeholder constraints

| ID | Constraint | Origin |
| --- | --- | --- |
| CON-01 | Processing of employee data complies with the GDPR, including Article 35 (DPIA). | Law |
| CON-02 | The system is designed so its outputs cannot be used to monitor or evaluate individual workers' performance or behaviour (EU AI Act, Annex III point 4). | Law, SH-8 |
| CON-03 | No kernel modules, keyloggers or screen capture. | SH-6, SH-1 |
| CON-04 | The governance plane is not on the path of any routine ribosome operation. | P6 |
| CON-05 | Cryptography uses established primitives only (Ed25519, X25519, HKDF-SHA-256, AES-256-GCM, SHA-256, scrypt). | SH-6 |
| CON-06 | The reference implementation runs on CPython 3.11 or later with no compiled extensions of its own. | SH-10 |

## 4 Stakeholder validation criteria

The pilot exit tests of RIB-CON-001 §8 are the validation criteria. They are restated with measurable
thresholds in RIB-VVP-010 §8.
