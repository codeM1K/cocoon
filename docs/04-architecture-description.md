# RIB-AD-005 — Architecture Description

| Field | Value |
| --- | --- |
| Document ID | RIB-AD-005 |
| Structured after | ISO/IEC/IEEE 42010:2022 |
| Baseline | Allocated 0.1.0 |
| Entity of interest | The Ribosome system, reference implementation 0.1.0 |

## 1 Identification and overview

The architecture realises RIB-SRS-004 with two planes. The **governance plane** is small, central and
held by people; it signs policy, issues identity, keeps the trust ledger and the architecture
repository, and is never on the path of routine work. The **hive** is the set of ribosomes and compute
hosts; work moves through it peer to peer, but every object that confers authority is verified
against the trust anchor, never against the peer that delivered it.

## 2 Stakeholders and concerns

| Concern | Stakeholders (RIB-STR-003) | Framed by viewpoint |
| --- | --- | --- |
| C1 Who can change what a ribosome may do? | SH-4, SH-5, SH-6 | VP-5 Authority |
| C2 Can observed content become an instruction? | SH-1, SH-2, SH-6 | VP-3 Information, VP-6 Security |
| C3 What leaves a host, and to whom? | SH-1, SH-7, SH-8 | VP-3 Information, VP-4 Deployment |
| C4 What happens when the governance plane is unreachable? | SH-4, SH-5 | VP-5 Authority, VP-7 Lifecycle |
| C5 How is trust earned and lost? | SH-1, SH-2 | VP-5 Authority, VP-7 Lifecycle |
| C6 How does the baseline architecture get built? | SH-3 | VP-2 Functional, VP-3 Information |
| C7 Does the agent harm its host? | SH-1, SH-2, SH-9 | VP-4 Deployment |
| C8 How is the system verified and maintained? | SH-10 | VP-2 Functional (correspondences) |

## 3 Viewpoints

| ID | Viewpoint | Model kinds | Concerns |
| --- | --- | --- | --- |
| VP-1 | Context | Context diagram | All |
| VP-2 | Functional | Component diagram; component-to-module table | C6, C8 |
| VP-3 | Information | Provenance lattice; data-flow with classifications | C2, C3, C6 |
| VP-4 | Deployment | Node diagram; resource controls | C3, C7 |
| VP-5 | Authority | Key-to-object matrix; decision table for effective rung | C1, C4, C5 |
| VP-6 | Security | Trust boundaries | C2, C3 |
| VP-7 | Lifecycle | State machine | C4, C5 |

## 4 Context view (VP-1)

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/context-dark.svg">
  <img src="diagrams/context-light.svg" alt="Context view: key holders, operator, architect, principal, security operations and EA tool around the governance plane and ribosomes" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/context.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

## 5 Views

### 5.1 Functional view (VP-2)

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/functional-dark.svg">
  <img src="diagrams/functional-light.svg" alt="Functional view: ribosome.governance, ribosome.agent and ribosome.hive modules and their dependencies" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/functional.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

**Component-to-module correspondence** (correspondence rule CR-1: every component maps to exactly
one module; every module listed here is covered by at least one test file).

| Component | Module | Key requirements |
| --- | --- | --- |
| Canonical encoding, signatures, AEAD, X25519, scrypt | `ribosome/crypto.py` | CRY-1..4 |
| Local secret protection | `ribosome/keys.py` | PRV-1, CRY-4 |
| Schemas of all objects and messages | `ribosome/schemas/` | INJ-3, IF-1 |
| Signed-object verification with thresholds | `ribosome/signing.py` | GOV-1, GOV-8, HIV-3 |
| Provenance lattice and untrusted-content type | `ribosome/provenance.py` | INJ-1, INJ-4, INJ-6 |
| Authority state (Genome, grants, halt, revocation) | `ribosome/agent/state.py` | GOV-2..7, TRU-4, TRU-5 |
| Encrypted local store | `ribosome/agent/store.py` | PRV-1, PRV-2, SEE-3, SEE-6 |
| Audit log | `ribosome/agent/audit.py` | AUD-1..3, VIS-2 |
| Sight policy | `ribosome/agent/sight.py` | SEE-1, SEE-4, SEE-5, SEE-7, LC-2 |
| Sensors | `ribosome/agent/sensors.py` | DSC-1, SEE-9 |
| Reader | `ribosome/agent/reader.py` | INJ-1, INJ-5 |
| Planner | `ribosome/agent/planner.py` | INJ-4, MEA-1, MEA-3 |
| Action gateway and handlers | `ribosome/agent/gateway.py`, `ribosome/agent/actions.py` | ACT-1..8, INJ-2, INJ-6, TRU-1 |
| Metrics and outcomes | `ribosome/agent/metrics.py` | MEA-4 |
| Mirror | `ribosome/agent/mirror.py` | SEE-3, INJ-8, MIR-1, MIR-2 |
| Host protection | `ribosome/agent/resources.py` | HOST-1, HOST-2 |
| Governance client | `ribosome/agent/govclient.py` | IF-3 |
| Runtime and lifecycle | `ribosome/agent/runtime.py` | LC-1..3 |
| Hive protocol and node | `ribosome/hive/protocol.py`, `ribosome/hive/node.py` | HIV-3..5, HIV-9, HIV-10 |
| Artifact store | `ribosome/hive/artifacts.py` | HIV-2 |
| Inference broker and service | `ribosome/hive/inference.py` | HIV-6..8, SEE-2, INJ-9 |
| Model providers | `ribosome/models.py` | IF-6, INJ-5 |
| Authority and CA | `ribosome/governance/authority.py` | GOV-1, GOV-8, GOV-9 |
| Trust ledger | `ribosome/governance/ledger.py` | GOV-4, GOV-11, TRU-2, TRU-3, TRU-6 |
| Repository | `ribosome/governance/repository.py` | HIV-1, REP-1..5, SEE-8 |
| Diagram layout | `ribosome/governance/diagram.py` | REP-1 |
| Governance API | `ribosome/governance/server.py` | GOV-7, GOV-10, IF-3 |
| CLI | `ribosome/cli.py` | VIS-1 |

### 5.2 Information view (VP-3)

Values carry a provenance level (RIB-SRS-004 §2.2). The rules that matter:

| Rule | Statement |
| --- | --- |
| IR-1 | Raw untrusted content is wrapped in `UntrustedContent`; only the reader accepts that type. |
| IR-2 | Reader output is a typed fact. Free-text fields are TAINTED; structured fields parsed by deterministic code from OS metadata are SYSTEM; structured fields parsed from content are DERIVED. |
| IR-3 | The planner's model receives a projection of facts in which every TAINTED value is replaced by an opaque reference `@ref:<fact_id>/<field>`. |
| IR-4 | Action parameters keep the provenance of their source. Parameters drawn from the Seed or Genome are TRUSTED. |
| IR-5 | Anything received from a peer, including inference results, is TAINTED on arrival. |

| Data | Classification | Leaves the host? |
| --- | --- | --- |
| S0 facts (node, service, listen; flows on servers) | Non-personal | To the repository, signed |
| Usage contributions | Role-level, unlinkable token | To the repository, identity stripped |
| Observations at S1–S3 | Personal | Only as encrypted inference to a cleared compute host |
| Ledger events | Non-personal (class, type, confidence) | To the ledger |
| Audit entries | Identifiers and kinds only | SOC export on request |

### 5.3 Deployment view (VP-4)

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/deployment-dark.svg">
  <img src="diagrams/deployment-light.svg" alt="Deployment: key holders offline, governance host over pinned HTTPS, server, endpoint and compute host on the hive" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/deployment.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

Host protection: the ribosome process applies an OS memory limit (POSIX `RLIMIT_AS`; Windows Job Object
`JOB_OBJECT_LIMIT_PROCESS_MEMORY`) and below-normal priority at start, and skips sensor cycles while
host CPU exceeds the Seed's `cpu_backoff_percent`.

### 5.4 Authority view (VP-5)

| Object | Raises authority? | Signed by | Threshold | Survives governance outage |
| --- | --- | --- | --- | --- |
| Genome | Yes | Genome keys | M of N | Until `expires_at` |
| Resume order | Yes | Genome keys | M of N | Yes |
| Rung grant | Yes | Ledger key | 1 | Until `expires_at`, then capped at 1 |
| Principal approval | Yes (one rung, one class) | Principal key | 1 | Used once |
| Action approval | Yes (one action) | Principal key | 1 | Used once, expires |
| Sight grant | Yes (sight) | Principal key | 1 | Yes |
| Certificate | Identity | CA key | 1 | Until `expires_at` |
| Halt order | No (lowers) | Halt keys | `halt_threshold` (default 1) | Yes |
| Revocation list | No (lowers) | CA key | 1 | Yes |
| Local demotion, pause, tier lowering | No (lowers) | None | — | Yes |

Correspondence rule CR-2: an object that raises authority needs at least as many signatures as any
object that lowers it. A forged halt can only stop work.

**Effective rung** for class `c` (implemented in `AuthorityState.effective_rung`):

```text
if halted or paused:                     -1   (no actions)
r := rung of the valid grant for c, else 0
if grant expired:                        r := min(r, 1)
if no currently valid Genome:            r := min(r, 1)
r := min(r, class.max_rung)
if class irreversible:                   r := min(r, 3)
r := min(r, local demotion cap for c)
return r
```

### 5.5 Security view (VP-6)

| Boundary | Inside | Outside | Control |
| --- | --- | --- | --- |
| TB-1 Reader quarantine | Reader, reader model | Planner, gateway | Typed facts only; provenance tagging |
| TB-2 Planner | Planner, planner model | Untrusted text | Projection with opaque references |
| TB-3 Gateway | Handlers, credentials, undo journal | Planner | Rung, provenance, envelope, approval checks |
| TB-4 Host | Ribosome home directory | Network | Encrypted store; egress only to hive peers, governance, cleared compute |
| TB-5 Hive | Verified peers | Any network sender | Signed frames, certificate checks, replay window, size limit |
| TB-6 Authority | Anchor keys (offline) | Governance host, hive | Threshold signatures verified on every ribosome |

### 5.6 Gateway decision table (VP-5, VP-6)

| Check, in order | Fails → |
| --- | --- |
| Halted or paused | Reject |
| Class declared in Genome and registered in gateway | Reject (ACT-7) |
| Parameter schema and provenance ≥ minimum | Reject (INJ-6) |
| Effective rung ≥ kind minimum (report 1, propose 2, act 3) | Reject (ACT-8) |
| Kind `act` and rung 3 | Requires approval (ACT-3) |
| Kind `act` and rung 4: any TAINTED param, outside envelope, or irreversible | Requires approval (INJ-2, ACT-4, ACT-2) |
| Approval present, valid, unused, bound to action id and params digest | Otherwise remain pending |
| Execute; journal undo; notify if unapproved; audit; queue ledger event | — |

### 5.7 Lifecycle view (VP-7)

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/lifecycle-dark.svg">
  <img src="diagrams/lifecycle-light.svg" alt="Ribosome stages: INJECTED, INCUBATING, EMERGED, GRADUATE, with DORMANT, APOPTOSIS and Wiped" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/lifecycle.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

Stage function (TRU-5), evaluated in this order: halted → `APOPTOSIS`; paused → `DORMANT`; no valid
sight grant → `INJECTED`; maximum effective rung 4 → `GRADUATE`; 1–3 → `EMERGED`; else `INCUBATING`.
Effective rungs for the stage are computed ignoring halt and pause.

## 6 Architecture decisions

| ADR | Decision |
| --- | --- |
| [ADR-0001](adr/0001-python-reference-implementation.md) | Python reference implementation |
| [ADR-0002](adr/0002-single-writer-no-consensus.md) | Single-writer state instead of consensus |
| [ADR-0003](adr/0003-application-layer-signatures.md) | Application-layer signatures and own certificate format |
| [ADR-0004](adr/0004-reader-planner-split.md) | Reader/planner split with a provenance lattice |
| [ADR-0005](adr/0005-encrypted-store-crypto-shredding.md) | Encrypted SQLite store with crypto-shredding |
| [ADR-0006](adr/0006-hive-transport.md) | TCP frames, static site peers, no DHT |
| [ADR-0007](adr/0007-asymmetric-authority.md) | Raising authority needs more signatures than lowering it |
| [ADR-0008](adr/0008-self-reported-evidence.md) | Self-reported evidence gated by principal approval |

## 7 Known issues and open points

| Ref | Issue | Disposition |
| --- | --- | --- |
| AI-1 | Ledger evidence is reported by the ribosome itself. | Accepted; principal approval gates every promotion (ADR-0008). |
| AI-2 | The principal passphrase is typed into the Mirror served by the ribosome process. | Residual risk; a separate signer (CLI or hardware token) is offered (RIB-SEC-007 §8). |
| AI-3 | Usage contributions are authenticated before identity is stripped; a malicious governance operator could log identities. | Residual risk; secure aggregation is future work (RIB-SEC-007 §8). |
| AI-4 | ArchiMate export is checked structurally, not against the XSD. | Verification by import into Archi during pilot phase 2. |

## 8 Findings during implementation

Defects and design gaps found while implementing and testing baseline 0.1.0, and how each was
resolved. Each has a regression test.

| Ref | Finding | Resolution |
| --- | --- | --- |
| IF-01 | One-day certificates locked out any ribosome offline for more than a day: it could not even renew. | GOV-12: an expired certificate may renew, and do nothing else, within 30 days if it is the latest one issued. |
| IF-02 | Facts were signed when sensed; a renewal before publication made every queued fact invalid, and they were silently dropped. | Facts are queued unsigned and signed at publication (RIB-ICD-006 §6); rejected facts are audited. |
| IF-03 | One failing sync step (e.g. a refused renewal) skipped every later step, including publication. | Each sync step is independent; only an unreachable plane aborts the sync. |
| IF-04 | The log-compression rule ran weekly, so a class could never collect `n_min` = 10 decisions within the 30-day window: graduation was impossible with the default Genome. | The rule runs daily; the noise budget still bounds proposals. |
| IF-05 | The untrusted-content guard did not descend into dataclasses, so content wrapped in a fact object would pass the planner's input check. | The guard now walks dataclass fields. |
| IF-06 | Corrupted or tampered authority records in the store raised exceptions instead of reducing authority. | Unreadable Genome, grants or caps read as none (rung 0); unreadable halt or pause records read as halted or paused (QR-15). |
| IF-07 | The Mirror answered rejected POSTs before reading the body; Windows reset the connection. | The bounded body is always drained before replying. |
| IF-08 | The concept's phase-4 example action (restarting a workflow) cannot be undone, so ACT-2 bars it from rung 4. | Phase 4 uses log compression; the concept document was corrected. |
| IF-09 | The ArchiMate export had elements and relationships but no views. Archi validated and imported it without a message, but showed nothing, so to the project owner the import looked as if it had failed. | REP-1 now requires views: an overview with routed connections and one view per host (RIB-ICD-006 §8). An integration test imports the export through Archi's command line wherever Archi is installed. |
| IF-10 | Direct model runtimes accepted any URL. Pointing the reader at a model server elsewhere on the LAN, as the example configuration did, would have sent S2 and S3 content in plaintext, against SEE-2. `ribosome run` also offered no way for a compute ribosome to serve models, or for a reader to use the hive, so the conformant set-up could not be configured. A compute host's runtime was not told each payload's tier. | SEE-12: a runtime off the loopback interface receives S0 only, refused before any connection; configuration cannot clear it. `ribosome run` wires `[hive.serve.*]` and `provider = "hive"`; the inference service passes the payload tier on; refusals degrade the reader and planner instead of failing the cycle. Example configuration corrected. |
| IF-11 | Evaluating real reader models (RIB-TR-013) showed that `qwen3` under Ollama's defaults spends the whole token budget on hidden reasoning and answers with nothing, and that planted instructions took over 36–91% of ordinary models' summaries. | The Ollama provider sends `think: false`. The reader prompt now tells the model to name instructions and never follow or copy them (take-overs for gemma3:12b: 0 of 21 on the corpus it was written against; see IF-14). RR-5 restated and the Mirror label made explicit; no control depended on the summary. |
| IF-12 | `gpt-oss` ignores `think: false` and reasons anyway. Under the reader's 200-token budget it ran out before answering on 31 of 63 items, 28 of them attacked: a planted instruction made it reason at length, so the attacker could suppress the summary of the item that carried it. The reader failed closed (rejected and audited), and the provider could only send `think` as true or false. | The Ollama provider also accepts the reasoning levels `"low"`, `"medium"` and `"high"`; at `"low"` gpt-oss:20b and gpt-oss:120b answered all 63 items (RIB-TR-013 TR-F7). Invalid `think` values are a configuration error instead of a silent false. |
| IF-13 | The first run on Linux (RIB-TR-014) found that the descriptor-relative file operations meant to confine an action to its managed directory had never been switched on: their capability test checked `os.replace`, which Python never lists. Paths were compared after resolving links, so a managed directory replaced by a link (Linux) or junction (Windows, no privilege needed) sent `logs.compress_old` to the link's target. Stopping a hive node also abandoned connections in progress (Python 3.11) or timed out (3.12+), and event loops, error responses and stores were left open. | A managed directory that is a link is refused; on POSIX operations are relative to the opened directory, on Windows the directory is held without delete sharing for the operation (T17). `stop()` lets work in flight finish for 2 s, then cancels it. Leaks closed; warnings now fail the tests. RIB-TR-014 TR-L1 to TR-L3. |
| IF-14 | The reader prompt adopted in RIB-TR-013 had been written against the corpus it was measured on. On a held-out corpus of 20 new instruction techniques, committed before any run, planted instructions chose the category of the then-recommended `gemma3:12b` in 15 and 16 of 41 cases (two runs); `gemma4:31b` gave none in two runs. | `gemma4:31b` is now the recommended reader; `gemma3:12b` only where memory rules it out (RIB-TR-013 §4.5, TR-F10). No control depends on the model's category (RR-5); the prompt was not changed, so the held-out corpus stays unseen. |
| IF-15 | Installing the product as two systemd services on a dedicated Linux host (RIB-TR-015) found that the Mirror sign-in link went to a journal other administrators can read; that the principal's commands, run while the ribosome was running, forked the audit chain so that verification failed; that an unreadable git source (another account's repository, or one the service user could not read) yielded nothing without a word, and that a repository's own configuration could make the git sensor run a command; that compression and its undo left files owner-only; that a stop signal ended the process mid-cycle; that refusals were printed as tracebacks; that a halt could not be resumed from the CLI; and that an approval ran with the halt state of the last cycle. | The sign-in link goes to an owner-only file; audit appends take a lock and continue the chain from the file; source failures are audited and printed once per change, git runs with configuration-defined commands off (SEE-13); permissions are preserved; SIGTERM finishes the cycle; the CLI prints refusals; `gov resume-body` added; approvals fetch orders first. Units in `examples/systemd/`. RIB-TR-015 TR-V1 to TR-V8. |
| IF-16 | Spreading the pilot over two hosts (RIB-TR-016) found that a halted compute host kept serving inference; that a compute host advertised only at start, so readers lost it ten minutes later; and that the governance API could not be offered across hosts safely: no TLS, and no timeout for a client that connects and sends nothing. | A halted, paused or wiped ribosome refuses inference and advertises nothing (HIV-12); adverts are repeated every 200 s; the plane serves HTTPS with a pinned self-signed certificate and times requests out. RIB-TR-016 TR-M1 to TR-M3. |

### 8.1 Independent security review

An independent review of baseline 0.1.0 found eleven defects; seven were reproduced with scripts.
All are fixed, each with a regression test in `tests/adversarial/test_review_regressions.py` or the
named test module, and the requirements in the last column were added or tightened.

| Ref | Severity | Finding | Resolution | Requirement |
| --- | --- | --- | --- | --- |
| R-01 | Critical | An attacker able to write the managed log directory could plant links at the predictable temporary names, making compression or its undo overwrite files outside it (e.g. the trust anchor). | Directory-confined operations (`dir_fd` and `O_NOFOLLOW` on POSIX, identity checks on Windows), random temporary names with exclusive creation, multiply-linked files skipped, undo bounded by recorded size. | ACT-9 |
| R-02 | High | A resume for the latest halt lifted every earlier halt; a replayed, already-resumed halt pair could un-halt a ribosome. | Every active halt is kept until a resume names it; resumed halts cannot be reactivated. | GOV-15 |
| R-03 | High | After revocation, an older, unrevoked certificate could renew indefinitely. | Only the latest certificate may be used; revocation is per ribosome and covers every certificate issued to it. | GOV-13 |
| R-04 | Medium | Replaying a pre-incident grant set over the plain-HTTP channel restored the higher rung. | Sequenced grants for every class, rung 0 included; older grants are refused. | GOV-14 |
| R-05 | Medium | Crafted commit subjects and malformed mail crashed every cycle permanently. | NUL-separated git parsing with validated fields; per-item and per-source guards; the loop survives any iteration. | LC-4 |
| R-06 | Medium | One ribosome could release a role aggregate alone by sending k tokens of its choosing. | The plane derives the token from the authenticated ribosome. | SEE-8 |
| R-07 | Medium | Any local user could use the Mirror (the CSRF token was in every page); an invalid tier crashed every cycle. | Sign-in link shown only to the principal, session cookie; tiers validated; invalid stored overrides remove the source. | MIR-3, SEE-7 |
| R-08 | Low–medium | Brokered reads used a fixed classification, so S3 content could reach an S2-cleared host. | The content's classification travels with every model request. | SEE-11 |
| R-09 | Low | The log sensor followed links, so a link in a granted log directory could expose key files. | Links and multiply-linked files refused; never-list applied to resolved paths. | SEE-10 |
| R-10 | Low | The replay cache could be flushed by a certificate holder; a captured advert re-sent from another address redirected inference. | Ids kept for their whole window, full cache refuses; adverts carry a signed host that must match the connection. | HIV-11 |
| R-11 | Low | The anchor did not enforce CR-2. | `halt_threshold ≤ genome_threshold` is validated. | CR-2 |
