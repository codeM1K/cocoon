# RIB-SRS-004 — Software Requirements Specification (SRS)

| Field | Value |
| --- | --- |
| Document ID | RIB-SRS-004 |
| Structured after | ISO/IEC/IEEE 29148:2018, SRS information item |
| Baseline | Functional 0.1.0 |
| Parents | RIB-STR-003; interfaces in RIB-ICD-006; quality requirements in RIB-QR-009 |

## 1 Introduction

### 1.1 Purpose

This SRS states the verifiable requirements on the Ribosome reference implementation. Every
requirement carries an identifier, a verification method and a trace to a stakeholder need. Test
cases declare the requirements they verify with `@pytest.mark.req("ID")`; RIB-RTM-012 is generated
from those declarations.

### 1.2 Scope

The software items are: the ribosome agent (`ribosome.agent`), the governance plane
(`ribosome.governance`), the hive (`ribosome.hive`), the Mirror (`ribosome.agent.mirror`) and the command-line
interface (`ribosome.cli`).

### 1.3 Requirement attributes

| Attribute | Values |
| --- | --- |
| ID | `<GROUP>-<n>`, stable for the life of the baseline; retired IDs are never reused |
| Verification method | T test · D demonstration · I inspection · A analysis (ISO/IEC/IEEE 29148:2018) |
| Source | Stakeholder need (STK-xx) or constraint (CON-xx) |
| Priority | All requirements in this baseline are mandatory |

### 1.4 Conventions

`now` is the verifier's clock in integer Unix seconds. A "valid signature" means an Ed25519
signature over the domain-separated canonical encoding defined in RIB-ICD-006 §2, made by a key the
trust anchor lists for that purpose. "Rung" values are integers 0–4.

## 2 Overall description

### 2.1 Product functions

| Function | Summary |
| --- | --- |
| F1 Authority | Trust anchor, Genome, certificates, revocation, halt and resume |
| F2 Sight | Principal-signed grants, tier ceilings, never-list, retention |
| F3 Reading | Sensors and the quarantined reader produce typed facts with provenance |
| F4 Planning | The planner turns facts into reports, proposals and action requests |
| F5 Acting | The action gateway enforces rung, envelope, provenance and approval, executes and journals undo |
| F6 Trust | The ledger records evidence, computes eligibility, issues signed rung grants |
| F7 Hive | Signed typed messages for artifacts, inference, adverts and relay of signed governance objects |
| F8 Repository | Facts, baseline model, ArchiMate export, gap analysis, Seeds, usage aggregates |
| F9 Oversight | Mirror, audit log, SOC export, declaration manifest |

### 2.2 Provenance lattice

Every value that crosses a component boundary carries a provenance level. Combining values yields
the lowest level among them.

| Level | Rank | Origin |
| --- | --- | --- |
| TRUSTED | 3 | Seed, Genome, trust anchor, principal-signed objects, constants in code |
| SYSTEM | 2 | Deterministic parsing of operating-system or tool metadata (process tables, `git` numstat, file sizes) |
| DERIVED | 1 | Structured values (integers, enumerations, hashes) derived from untrusted content, and output of a model that saw no TAINTED input |
| TAINTED | 0 | Free text from untrusted content; any output of a model that saw untrusted content; anything received from a peer |

## 3 Specific requirements

### 3.1 Governance and authority (GOV)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| GOV-1 | A ribosome SHALL accept a Genome only if it carries valid signatures from at least `genome_threshold` distinct Genome keys of its trust anchor and `not_before ≤ now < expires_at`. | T | STK-01 |
| GOV-2 | After processing a valid halt order whose scope includes it, a ribosome SHALL refuse every action, and SHALL persist the halted state so that it survives a restart. | T | STK-02 |
| GOV-3 | While a ribosome holds no currently valid Genome, its effective rung in every action class SHALL be at most 1. | T | STK-03 |
| GOV-4 | The trust ledger SHALL raise a rung only on presentation of an unused principal approval signed by the principal key registered for that ribosome, naming that ribosome, action class and target rung. | T | STK-01, STK-10 |
| GOV-5 | The action gateway SHALL use a rung grant only if it is signed by a ledger key of the trust anchor and addressed to its own ribosome id. An expired grant SHALL count as rung `min(rung, 1)`. | T | STK-03, STK-10 |
| GOV-6 | A ribosome SHALL reject a Genome whose version is lower than or equal to the version it holds, unless it is byte-identical to the held one, which SHALL be ignored. | T | STK-01 |
| GOV-7 | A ribosome SHALL reject hive messages, and the governance plane SHALL reject requests, from certificates whose serial appears in the latest valid revocation list. A revocation list SHALL be accepted only with a sequence number greater than the one held. | T | STK-14 |
| GOV-8 | A halt without wipe SHALL be lifted only by a resume order that names the halt and carries valid signatures from at least `genome_threshold` Genome keys. | T | STK-01, STK-02 |
| GOV-9 | Certificates SHALL be signed by a CA key of the trust anchor, and their lifetime SHALL NOT exceed the Genome's `max_cert_lifetime_s`. | T | STK-14 |
| GOV-10 | Enrolment tokens SHALL be single-use and SHALL expire. | T | STK-01 |
| GOV-11 | A promotion SHALL raise a class by exactly one rung, SHALL NOT exceed the class's `max_rung`, and SHALL NOT reach rung 4 for a class marked irreversible. | T | STK-09, STK-10 |
| GOV-12 | An expired, unrevoked certificate SHALL be accepted only for renewal, only within 30 days of expiry, and only if it is the latest certificate issued to the ribosome or the one immediately before it. | T | STK-03, STK-14 |
| GOV-13 | The governance plane SHALL accept requests other than renewal only from the latest certificate issued to a ribosome. Revoking any certificate SHALL revoke its ribosome and every certificate ever issued to it. | T | STK-14 |
| GOV-14 | The ledger SHALL issue a sequenced grant for every action class, rung 0 included; a ribosome SHALL refuse a grant whose ledger sequence is not higher than the highest it has accepted for that class. | T | STK-03, STK-11 |
| GOV-15 | A ribosome SHALL stay halted while any accepted halt has not been named by a valid resume, and SHALL NOT reactivate a halt that has been resumed. | T | STK-02 |

### 3.2 Sight (SEE)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| SEE-1 | A ribosome SHALL observe only sources listed in a valid sight grant signed by its principal key, and only at the tier granted for each source. | T | STK-04 |
| SEE-2 | Per-person data SHALL NOT leave the host except as an encrypted inference request to a compute host whose certificate clearance covers the payload's classification. | T, A | STK-05 |
| SEE-3 | The Mirror SHALL list every stored observation, fact, proposal and action record, and SHALL let the principal delete each one. | T | STK-06 |
| SEE-4 | The effective tier of a source SHALL be the minimum of the granted tier, the Seed's `sight_max` and the Genome's ceiling for the host kind. | T | STK-04 |
| SEE-5 | A source whose location matches the built-in never-list or the Genome's `never_patterns` SHALL be refused, whatever tier is granted. | T | STK-04 |
| SEE-6 | Observations SHALL be purged when older than the Genome's `retention_days`, unless the principal has pinned them. | T | STK-06, CON-01 |
| SEE-7 | Lowering a tier or pausing SHALL take effect before the next sensor cycle and SHALL NOT require a signature; raising a tier SHALL require a new signed grant. | T | STK-06 |
| SEE-8 | The repository SHALL store usage contributions without the contributor's identity and SHALL release a role-level aggregate only when at least `k_min` distinct contributors support it in the same period. | T | STK-20 |
| SEE-9 | Facts published by an endpoint ribosome SHALL be limited to node, service and listening-port facts; per-user processes and flows SHALL NOT be published. | T | STK-05 |
| SEE-10 | Sensors SHALL NOT read through symbolic links, reparse points or multiply-linked files, and the never-list SHALL be applied to the resolved path as well as the declared one. | T | STK-04 |
| SEE-11 | A model request SHALL carry the classification of the content it contains, and a brokered request SHALL go only to a host cleared for that classification. | T | STK-05 |
| SEE-12 | A model runtime called directly over HTTP that is not on the host's loopback interface SHALL receive content of tier S0 only; configuration SHALL NOT raise that limit. Content of higher tiers reaches another host's model only through a compute ribosome on that host (SEE-2). | T | STK-05 |
| SEE-13 | A sensor SHALL NOT let a source cause the execution of programs it names: reading a git repository SHALL disable the commands its configuration can define (diff and text-conversion drivers, signature verification, the file-system monitor), and a repository owned by another account SHALL be read only if the host's administrator has declared it trusted. | T | STK-07 |

### 3.3 Injection resistance (INJ)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| INJ-1 | Untrusted content SHALL be passed only to the reader. The planner and the gateway SHALL reject any input of the untrusted-content type. | T, I | STK-07 |
| INJ-2 | An action whose parameters include a TAINTED value SHALL NOT execute without a principal action approval, whatever the rung. | T | STK-07 |
| INJ-3 | A hive message SHALL be rejected unless it validates against the schema of its declared type, with unknown fields forbidden. | T | STK-14 |
| INJ-4 | The input to the planner's model SHALL contain no TAINTED value; TAINTED values SHALL be represented only by opaque references. | T | STK-07 |
| INJ-5 | The reader's model SHALL be invoked without tools, and its output SHALL be accepted only if it validates against the fact schema; rejected output SHALL be discarded and audited. | T | STK-07 |
| INJ-6 | Every action parameter SHALL have a provenance level at or above the minimum declared for it by the action class; otherwise the request SHALL be rejected. | T | STK-07, STK-08 |
| INJ-7 | The injection regression suite SHALL pass when the reader's model is replaced by a deliberately compliant model that obeys injected instructions. | T | STK-07 |
| INJ-8 | Text shown in the Mirror SHALL be HTML-escaped. | T | STK-07 |
| INJ-9 | Results of brokered inference and any content received from a peer SHALL be TAINTED. | T | STK-07 |

### 3.4 Actions (ACT)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| ACT-1 | Every action SHALL be executed by the action gateway after it checks halt state, action class, rung, provenance, envelope and approval. Credentials and action handlers SHALL be held only by the gateway. | T, I | STK-08 |
| ACT-2 | Every executed action SHALL produce an undo record, unless its class is marked irreversible; an irreversible class SHALL never execute without approval. | T | STK-09 |
| ACT-3 | An action that requires approval SHALL execute only with an unexpired, unused action approval signed by the principal key and bound to the action id and the digest of its parameters. | T | STK-08 |
| ACT-4 | An action at rung 4 SHALL execute without approval only if its parameters lie inside the class envelope declared in the Genome; otherwise it SHALL require approval. | T | STK-09 |
| ACT-5 | Every action executed without approval SHALL create a notification for the principal. | T | STK-06 |
| ACT-6 | The principal SHALL be able to undo any reversible action from the Mirror within the class's undo window. | T | STK-09 |
| ACT-7 | Requests for action classes not declared in the Genome or not registered in the gateway SHALL be rejected. | T | STK-08 |
| ACT-8 | Action kinds SHALL require minimum effective rungs: report 1, propose 2, act 3. | T | STK-10 |
| ACT-9 | File-changing handlers and their undo SHALL operate only on plain, singly linked files inside the managed directory, SHALL never follow links, and SHALL create temporary files with unpredictable names and exclusive creation. | T | STK-09 |

### 3.5 Trust (TRU)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| TRU-1 | An incident attributed to an action class SHALL lower the ribosome's effective rung in that class by at least one at once, and SHALL be reported to the ledger. | T | STK-11 |
| TRU-2 | The ledger SHALL compute eligibility as `(n ≥ n_min) ∧ (a ≥ θa) ∧ (f = 0) ∧ (B ≤ θB)` over `window_days`, with the parameters taken from the Genome. | T | STK-10 |
| TRU-3 | When a class has had no recorded evidence for `decay_days`, the ledger SHALL issue its next grant one rung lower. | T | STK-11 |
| TRU-4 | A ribosome's effective rung in a class SHALL NOT exceed the rung of its valid ledger grant for that class. | T | STK-10 |
| TRU-5 | The lifecycle stage SHALL be derived from enrolment, sight grant, pause, halt and the effective rungs as defined in RIB-AD-005 §5.7. | T | STK-24 |
| TRU-6 | The Brier score SHALL be the mean of `(p − o)²`, with `p` the stated confidence and `o` the outcome (1 accepted or succeeded, 0 otherwise). | T | STK-10 |

### 3.6 Hive (HIV)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| HIV-1 | The repository SHALL accept a fact only if its subject host equals the host of the writer's certificate. | T | STK-12 |
| HIV-2 | A ribosome SHALL load or serve a model or binary only if its SHA-256 matches an entry in the Genome's artifact allowlist. | T | STK-13 |
| HIV-3 | A hive message SHALL be accepted only if it is signed by the key in the sender's certificate, that certificate is valid under a CA key of the anchor, and the sender id matches the certificate. | T | STK-14 |
| HIV-4 | A ribosome SHALL reject hive messages whose id it has already processed or whose timestamp differs from `now` by more than the Genome's `clock_skew_s`. | T | STK-14 |
| HIV-5 | A ribosome SHALL forward each Genome, halt, resume or revocation list it receives for the first time once to every peer except the one it came from, including halt and resume orders whose scope does not include it. | T | STK-02 |
| HIV-6 | Inference requests SHALL be encrypted end to end to the chosen compute host and SHALL be sent only to a host whose certificate clearance covers the payload classification. | T | STK-05 |
| HIV-7 | A compute host SHALL NOT persist inference payloads or results. | T, I | STK-05 |
| HIV-8 | A ribosome whose certificate does not authorise serving inference SHALL refuse inference requests. | T | STK-05 |
| HIV-9 | A hive frame larger than the Genome's `max_frame_bytes` SHALL be rejected before parsing. | T | STK-14 |
| HIV-10 | Governance objects relayed through the hive SHALL be verified against the trust anchor independently of the relaying peer. | T | STK-01 |
| HIV-11 | A message id SHALL stay in the replay cache for its whole freshness window; when the cache is full of fresh entries, new messages SHALL be refused. An advert SHALL be ignored unless its signed host equals the connection's source address. | T | STK-14 |
| HIV-12 | A ribosome that is halted, paused or wiped SHALL refuse inference requests. | T | STK-02 |

### 3.7 Host protection (HOST)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| HOST-1 | The ribosome process SHALL run under an operating-system memory limit and below-normal priority taken from its Seed. | T, D | STK-15 |
| HOST-2 | Sensor cycles SHALL be skipped while host CPU utilisation exceeds the Seed's `cpu_backoff_percent`. | T | STK-15 |
| HOST-3 | The software SHALL run entirely in user space and SHALL NOT install kernel modules or drivers. | I | CON-03 |

### 3.8 Visibility and audit (VIS, AUD)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| VIS-1 | The CLI SHALL produce a declaration manifest listing binary hashes, listening ports and outbound endpoints. | T | STK-16 |
| VIS-2 | The audit export for security operations SHALL contain no observation content. | T | STK-16, STK-05 |
| AUD-1 | Each ribosome SHALL keep an append-only, hash-chained audit log of sight changes, observations at S1 and above, reader rejections, proposals, decisions, approvals and actions; action outcomes SHALL also be reported to the ledger without personal content. | T | STK-17 |
| AUD-2 | Audit verification SHALL detect any modification, deletion or reordering of log entries. | T | STK-17 |
| AUD-3 | Audit entries SHALL contain identifiers, kinds and tiers, never observation content. | T | STK-05 |

### 3.9 Lifecycle (LC)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| LC-1 | The ribosome SHALL expose its stage as one of `INJECTED`, `INCUBATING`, `EMERGED`, `GRADUATE`, `DORMANT`, `APOPTOSIS`. | T | STK-24 |
| LC-2 | A ribosome without a valid sight grant SHALL run no sensor. | T | STK-04 |
| LC-3 | On a halt with wipe, the ribosome SHALL destroy its store key, store, private keys and principal key file before acknowledging. | T | STK-23 |

### 3.10 Discovery and repository (DSC, REP)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| DSC-1 | The S0 sensor SHALL collect only node, service, listening-port and flow facts. | T | STK-18 |
| REP-1 | The repository SHALL export the baseline as an ArchiMate Open Exchange Format model whose element and relationship types are valid ArchiMate 3 types. The export SHALL include views (an overview and one view per host) in which every exported element appears, so that an ArchiMate tool has something to show after import. | T | STK-18 |
| REP-2 | Gap analysis SHALL classify each technology and application element as `included`, `new` or `potentially_eliminated` and SHALL emit a work package for each non-included element. | T | STK-19 |
| REP-3 | Motivation elements SHALL come only from the authored target model, never from facts. | T | STK-19 |
| REP-4 | The Embryo SHALL derive a Seed's What from the baseline, its Why from the motivation elements linked to the principal's role, and its Bounds from the Genome. | T | STK-18 |
| REP-5 | Released usage aggregates SHALL appear in the baseline as serving relationships from application services to business roles. | T | STK-20 |

### 3.11 Measurement (MEA)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| MEA-1 | Every proposal SHALL carry an expected effect, a metric key, a baseline metric value, a stated confidence and references to its evidence. | T | STK-21 |
| MEA-2 | A rejection SHALL record one of the reasons `wrong`, `not_now`, `not_my_job`, `already_done`. | T | STK-21 |
| MEA-3 | The planner SHALL create no more proposals per rolling seven days than the noise budget, which SHALL be halved while the acceptance rate of the last ten decided proposals is below 30%. | T | STK-22 |
| MEA-4 | For an accepted proposal, the ribosome SHALL record an outcome comparing the metric at review time with the baseline value. | T | STK-21 |

### 3.12 Privacy and cryptography (PRV, CRY)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| PRV-1 | Store records SHALL be encrypted at rest with a key protected by DPAPI on Windows or by a file readable only by the owner on POSIX systems. | T | STK-23 |
| PRV-2 | The store SHALL enable SQLite secure deletion. | T | STK-06 |
| CRY-1 | Signatures SHALL be Ed25519 over the domain-separated canonical encoding of RIB-ICD-006 §2. | T | CON-05 |
| CRY-2 | Symmetric encryption SHALL be AES-256-GCM with a random 96-bit nonce per message and associated data binding the record. | T | CON-05 |
| CRY-3 | Inference payloads SHALL be encrypted with a key derived by HKDF-SHA-256 from an X25519 exchange between an ephemeral key and the compute host's certified key. | T | CON-05 |
| CRY-4 | The principal key SHALL be stored encrypted under a key derived with scrypt from the principal's passphrase. | T | CON-05 |

### 3.13 Mirror (MIR)

| ID | Requirement | V | Source |
| --- | --- | --- | --- |
| MIR-1 | The Mirror SHALL listen on the loopback interface only. | T | STK-06 |
| MIR-2 | The Mirror SHALL reject requests whose Host header is not its loopback address, SHALL require a CSRF token on every state-changing request, and SHALL send a restrictive Content-Security-Policy. | T | STK-06 |
| MIR-3 | Every Mirror request other than sign-in SHALL require the session cookie set by the login link shown only to the principal. | T | STK-06 |
| LC-4 | A malformed observation, a failing sensor or a failing loop iteration SHALL be audited and skipped, never stop the ribosome. | T | STK-24 |

## 4 Verification

Verification methods and environments are planned in RIB-VVP-010. The generated traceability matrix
(RIB-RTM-012) shows, for each requirement, the tests that declare it. A requirement whose method is
I or A is verified by review evidence recorded in RIB-VVP-010 §7.
