# RIB-SEC-007 — Security and Privacy Specification

| Field | Value |
| --- | --- |
| Document ID | RIB-SEC-007 |
| Structured after | ISO/IEC 27005:2022 (risk), ISO/IEC 27001:2022 Annex A and ISO/IEC 27002:2022 (controls), ISO/IEC 29100 (privacy framework) |
| Baseline | Allocated 0.1.0 |

## 1 Assets

| ID | Asset | Owner | Impact if compromised |
| --- | --- | --- | --- |
| A-1 | Genome and resume signing keys | Key holders | Hive-wide policy takeover |
| A-2 | Halt keys | Halt key holders | Hive-wide denial of service |
| A-3 | CA and ledger keys | Governance operator | Forged identities; forged rung grants |
| A-4 | Principal keys | Each principal | Forged approvals for that principal's ribosome |
| A-5 | Ribosome signing and key-exchange keys | Ribosome | Impersonation of one ribosome |
| A-6 | Local store (observations S1–S3) | Principal | Disclosure of personal data |
| A-7 | Managed directories and systems the gateway can change | Service owner | Integrity and availability of the host |
| A-8 | Architecture repository | Architect | Wrong baseline; topology disclosure |
| A-9 | Audit logs | Principal, SOC | Loss of accountability |

## 2 Threat model

Threats are ranked by blast radius. STRIDE category and the OWASP Top 10 for LLM Applications (2025)
identifier are given where they apply.

| ID | Threat | STRIDE | OWASP LLM | Controls (requirements) |
| --- | --- | --- | --- | --- |
| T1 | Prompt injection in an email, ticket, commit message, log or web page | T, E | LLM01 | Reader quarantine (INJ-1, INJ-5); provenance and opaque references (INJ-4); parameter provenance (INJ-6); tainted parameters force approval (INJ-2); gullible-model regression suite (INJ-7) |
| T2 | Worm: an injected instruction spreading through the hive | T, E | LLM01 | Typed messages only (INJ-3); peer content TAINTED (INJ-9); no message type carries free text to a model's instructions |
| T3 | Compromised ribosome or host | S, E | LLM06 | Credentials only in the gateway (ACT-1); short-lived certificates (GOV-9); revocation (GOV-7); local demotion (TRU-1) |
| T4 | Malicious model or binary | T | LLM03 | Allowlist and SHA-256 (HIV-2) |
| T5 | Exfiltration of host content | I | LLM02 | Sight tiers (SEE-1, SEE-4, SEE-5); egress only as encrypted inference to cleared hosts (SEE-2, HIV-6); model runtimes off the loopback interface receive S0 only (SEE-12); endpoint fact limits (SEE-9) |
| T6 | Operator turns ribosomes into surveillance | I | — | Per-person data never published; no query path; anonymous usage contributions with k-anonymity (SEE-8); purpose change requires a new Genome visible to principals |
| T7 | Forged Genome or resume | S, E | — | M-of-N threshold signatures (GOV-1, GOV-8); rollback protection (GOV-6) |
| T8 | Forged halt | S, D | — | Halt-key signatures; worst case is denial of service (ADR-0007) |
| T9 | Well-meant but harmful action | — | LLM06, LLM09 | Rungs, envelopes, approvals, undo, demotion (ACT-2..6, TRU-1) |
| T10 | Being mistaken for malware | — | — | Declaration manifest (VIS-1); SOC export (VIS-2); no stealth requirements |
| T11 | Replay of hive messages or governance requests | S, T | — | Message ids and time window (HIV-4); request ids (IF-3) |
| T12 | Hive flooding | D | LLM10 | Frame size limit (HIV-9); one frame per connection; bounded inference queue |
| T13 | Cross-site request to the Mirror from a hostile web page; DNS rebinding | S, T | LLM05 | Loopback bind, Host check, CSRF token, CSP (MIR-1, MIR-2); approvals need the passphrase |
| T14 | Script injection through observed text shown in the Mirror | T | LLM05 | HTML escaping (INJ-8) |
| T15 | Local attacker reads the store | I | LLM02 | AES-256-GCM per record (CRY-2); key under DPAPI or owner-only file (PRV-1); short retention (SEE-6) |
| T16 | Self-promotion by a compromised ribosome | E | LLM06 | No local promotion (TRU-4); grants signed by the ledger (GOV-5); promotion needs principal signature (GOV-4) |
| T17 | Path traversal through action parameters, or through links in or in place of a managed directory | T | LLM06 | Paths must be TRUSTED and inside managed directories (INJ-6, ACT-4); a managed directory that is a link or junction is refused; files are opened without following links and checked against the entry inspected; on POSIX every operation is relative to the opened directory, on Windows the directory is held so it cannot be swapped (RIB-TR-014 TR-L1) |
| T18 | Model output used as code or markup | T | LLM05 | Proposals are inert drafts; Mirror escapes; no handler evaluates model output |
| T19 | A source names a program the sensor runs: a repository's configuration defines a diff or text-conversion driver, signature check or file-system monitor that git executes as the ribosome's user | E | LLM06 | The git sensor switches these off on every call; git's refusal of repositories owned by another account is kept, and trusting one is the administrator's decision (SEE-13, RIB-TR-015 TR-V3) |
| T20 | Another local administrator reads the Mirror sign-in link from the service journal and signs in | I | — | The link is written to an owner-only file and printed only to an interactive terminal (MIR-3, RIB-TR-015 TR-V1); approvals still need the principal passphrase |

## 3 Security functions

| Function | Mechanism | Requirements |
| --- | --- | --- |
| Identity | Ed25519 keys per ribosome; certificates from CA keys; `ribosome_id` derived from the key | GOV-9, HIV-3 |
| Authority | Trust anchor with thresholds; signed Genome, grants, orders, approvals | GOV-1..8, GOV-11 |
| Confidentiality at rest | AES-256-GCM per record; DPAPI or owner-only key file; crypto-shredding on wipe | PRV-1, CRY-2, LC-3 |
| Confidentiality in transit | End-to-end encryption of inference payloads; facts are non-personal by construction | CRY-3, SEE-2 |
| Integrity | Signatures on every authority-bearing object; hash-chained audit | CRY-1, AUD-2 |
| Availability of host | Memory limit, priority, CPU backoff | HOST-1, HOST-2 |
| Accountability | Audit log, ledger events, SOC export | AUD-1, VIS-2 |

## 4 Key management

| Key | Generated by | Stored | Rotation |
| --- | --- | --- | --- |
| Genome keys (N) | Each key holder, `ribosome gov keygen` | Offline, passphrase-encrypted | New anchor release |
| Halt keys | Halt key holders | Offline or on an emergency workstation | New anchor release |
| CA key, ledger key | Governance operator | Governance host, passphrase-encrypted | New anchor release |
| Principal key | `ribosome enrol` on the principal's host | scrypt + AES-256-GCM (CRY-4) | Re-enrolment |
| Ribosome keys | `ribosome enrol` | Protected by the store-key mechanism | Re-enrolment; certificate renewal |

The reference implementation stores anchor private keys as passphrase-encrypted files. An operator
SHOULD move Genome and halt keys to hardware tokens; the signing interface takes detached signatures
so that offline signing is possible (`ribosome gov sign`).

## 5 Secure development measures

- Subprocesses are invoked with argument lists, never through a shell.
- All network input is parsed into strict schemas with unknown fields forbidden.
- No `eval`, `exec`, `pickle` or YAML loading of untrusted data.
- Static analysis: ruff (including the bandit-derived `S` rules) and mypy in strict mode, both clean.

## 6 ISO/IEC 27001:2022 Annex A — technical measures provided

| Annex A control | Measure in Ribosome |
| --- | --- |
| 5.12 Classification of information | Sight tiers S0–S3; payload classification on inference requests |
| 5.15 Access control | Sight grants; rungs per action class; gateway checks |
| 5.16 Identity management | Certificates bound to keys; `ribosome_id` derived from the key |
| 5.17 Authentication information | Principal key under scrypt; ribosome keys under DPAPI or owner-only files |
| 5.18 Access rights | Rung grants issued and expired by the ledger; revocation lists |
| 5.24–5.26 Incident management | Incident flag, automatic demotion, ledger record, halt |
| 5.28 Collection of evidence | Hash-chained audit log, ledger anchor of audit heads |
| 5.34 Privacy and protection of PII | Locality rules, k-anonymous aggregates, retention, deletion |
| 8.2 Privileged access rights | Credentials only in the gateway; act-kind actions need rung ≥ 3 |
| 8.3 Information access restriction | Never-list; tier ceilings |
| 8.7 Protection against malware | Artifact allowlist with hashes; signed frames |
| 8.10 Information deletion | Mirror deletion with SQLite secure delete; crypto-shredding on wipe |
| 8.12 Data leakage prevention | Egress limited to hive peers, governance and cleared compute hosts |
| 8.15 Logging | Audit log; SOC export |
| 8.16 Monitoring activities | Declaration manifest and audit feed for the SOC |
| 8.20 Networks security | Signed frames, replay window, frame size limit |
| 8.24 Use of cryptography | Ed25519, X25519, HKDF-SHA-256, AES-256-GCM, scrypt |
| 8.25 Secure development life cycle | RIB-LCM-011; static analysis; tests traced to requirements |
| 8.28 Secure coding | §5 |
| 8.29 Security testing | Injection suite, hive negative tests, Mirror request-forgery tests |
| 8.32 Change management | Genome release process; baselines (RIB-LCM-011) |

## 7 Privacy (ISO/IEC 29100 principles)

| Principle | How Ribosome applies it |
| --- | --- |
| Consent and choice | Sight above S0 only by principal-signed grant; pause and lower at any time |
| Purpose legitimacy and specification | Genome `purpose` shown in the Mirror; per-person reporting out of purpose |
| Collection limitation | Declared sources only; never-list; endpoint fact limits |
| Data minimisation | Facts typed and minimal; audit carries no content |
| Use, retention and disclosure limitation | Local use; retention purge; disclosure only as encrypted inference or k-anonymous aggregates |
| Accuracy and quality | Principal sees and can delete everything; rejected reader output discarded |
| Openness, transparency and notice | Mirror; declaration manifest; purpose statement |
| Individual participation and access | Mirror lists all records and supports deletion |
| Accountability | Audit log; ledger; DPIA inputs below |
| Information security | §3 |
| Privacy compliance | DPIA before endpoint deployment (OP-1) |

**DPIA inputs (GDPR Article 35(7)).** Description of processing: RIB-OPS-002 §6. Necessity and
proportionality: tiers, locality and k-anonymity (§7). Risks to data subjects: T5, T6, T14, T15.
Measures: §3, §6.

## 8 Residual risks

| ID | Residual risk | Rationale for acceptance | Future measure |
| --- | --- | --- | --- |
| RR-1 | A root-level attacker on a host can read what that ribosome holds while it runs. | Inherent to any agent; limited by short retention. | TPM-sealed keys |
| RR-2 | The principal passphrase passes through the ribosome process when approving in the Mirror. The Mirror's sign-in link is a bearer secret shown in the principal's console. | Convenience for the pilot; CLI signing is available. | Separate signer process or hardware token; OS-authenticated local socket |
| RR-3 | The governance plane holds the secret that derives usage tokens, so its operator could link stored contributions to ribosomes. | Rows are stored without identity; the operator is a governed role; one ribosome counts once (R-06). | Secure aggregation or blind signatures |
| RR-4 | Ledger evidence is self-reported. | Promotion still requires the principal's signature. | Principal-signed decisions |
| RR-5 | The reader's summary shown to the principal is text the content can dictate. Ordinary models obeyed planted instructions in 36–91% of summaries with the original prompt. With the adopted prompt, on a held-out corpus of 20 techniques, at most 3 of 60 summaries per model and none for gemma4:31b, gemma3:12b or gpt-oss:120b; instructions chose the model's category in none of 82 cases for gemma4:31b and in 24–59% for the others (RIB-TR-013 §4.5). | The summary is TAINTED, never drives an action and never reaches the planner; the Mirror labels it as content-dictated and shows the source text beside it; the reader prompt tells the model to name instructions, not follow them. | Reader models chosen on RIB-TR-013 results; constrained output formats |
| RR-6 | Hive frames are signed, not encrypted: certificates (host, role, principal identifier, clearance), message types, request identifiers and timing are visible on the LAN, and on an endpoint they show when its principal's content is being read. The governance API runs over TLS with a pinned certificate since RIB-TR-016. | Inference payloads are end-to-end encrypted (a LAN capture in RIB-TR-016 found no content in clear); every authority object is signed and sequenced against replay (GOV-6, GOV-14, GOV-15). | Link encryption for the hive in a later baseline |
| RR-7 | The hive replay cache is in memory: after a restart, a message still inside its 5-minute window can be replayed once. | Replays of adverts, artifacts and relays are idempotent; inference replays cost compute but reveal nothing. | Persist the cache |
| RR-8 | On Windows, file actions cannot use `dir_fd`; a link swapped in between inspection and opening is detected by identity checks rather than prevented. | Every opened file is compared with the entry inspected; temporary files are new and exclusive. | Handle-relative operations via the Win32 API |
