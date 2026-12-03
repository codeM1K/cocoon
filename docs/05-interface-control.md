# RIB-ICD-006 — Interface Control Document

| Field | Value |
| --- | --- |
| Document ID | RIB-ICD-006 |
| Structured after | ISO/IEC/IEEE 29148:2018, interface requirements |
| Baseline | Allocated 0.1.0 |
| Implemented in | `ribosome.crypto`, `ribosome.schemas`, `ribosome.hive`, `ribosome.governance.server`, `ribosome.agent.mirror` |

## 1 Interfaces

| ID | Interface | Between | Transport |
| --- | --- | --- | --- |
| IF-1 | Signed objects | All components | Canonical JSON (§2) |
| IF-2 | Hive protocol | Ribosome ↔ ribosome / compute host | TCP, length-prefixed frames (§5) |
| IF-3 | Governance API | Ribosome, operator ↔ governance plane | HTTP/1.1 JSON (§6) |
| IF-4 | Mirror | Principal's browser ↔ local ribosome | HTTP/1.1 HTML on loopback (§7) |
| IF-5 | ArchiMate export | Repository → EA tools | Open Exchange Format XML (§8) |
| IF-6 | Model runtimes | Ribosome / compute host → Ollama or OpenAI-compatible server | HTTP JSON (§9) |
| IF-7 | Local files | Ribosome home directory | Files (§10) |

## 2 Encoding and signatures (IF-1)

**Canonical JSON.** UTF-8; object keys sorted by Unicode code point; separators `,` and `:` with no
whitespace; non-ASCII characters emitted literally; `NaN` and infinities forbidden. Signed bodies
SHALL contain no floating-point numbers: ratios are integers in per-mille, times are integer Unix
seconds.

**Binary values** are base64url without padding (`b64u`).

**Key identifier.** `kid` = first 16 hex characters of SHA-256 over the 32-byte raw public key.

**Public key object.** `{"alg": "Ed25519" | "X25519", "kid": str, "pub": b64u}`.

**Signature input.** `b"RIBOSOME/1" ‖ 0x00 ‖ ASCII(kind) ‖ 0x00 ‖ canonical(body)`. The kind is part of
the signed bytes so that a signature on one object kind can never be replayed as another.

**Signed object.**

```json
{"kind": "genome", "body": {"…": "…"}, "sigs": [{"kid": "…", "sig": "b64u"}], "cert": null}
```

`cert` carries the signer's certificate (itself a signed object of kind `certificate`) when the signer
is a ribosome; it is `null` for objects signed by anchor keys or principal keys. A verifier SHALL
reject duplicate `kid` values and count each distinct authorised key once toward a threshold.

| Kind | Signed by | Threshold |
| --- | --- | --- |
| `genome` | Genome keys | `genome_threshold` |
| `resume_order` | Genome keys | `genome_threshold` |
| `halt_order` | Halt keys | `halt_threshold` |
| `certificate`, `seed`, `revocation_list` | CA keys | 1 |
| `rung_grant` | Ledger keys | 1 |
| `principal_approval`, `action_approval`, `sight_grant` | Registered principal key | 1 |
| `fact`, `gov_request`, `hive_message` | Ribosome key, with `cert` | 1 |

## 3 Trust anchor

Installed out of band at enrolment and never received over the hive. The operator compares its
fingerprint, the hex SHA-256 of its canonical encoding, before enrolment.

| Field | Type | Meaning |
| --- | --- | --- |
| `anchor_version` | int | 1 |
| `enterprise` | str | Organisation name |
| `genome_keys` | PublicKey[] | Keys that may sign Genomes and resume orders |
| `genome_threshold` | int ≥ 1 | Distinct Genome keys required |
| `halt_keys` | PublicKey[] | Keys that may sign halt orders |
| `halt_threshold` | int ≥ 1 | Distinct halt keys required |
| `ca_keys` | PublicKey[] | Keys that sign certificates, Seeds, revocation lists |
| `ledger_keys` | PublicKey[] | Keys that sign rung grants |
| `governance_url` | str | Base URL of the governance API |

## 4 Object bodies

Tiers are the strings `S0` < `S1` < `S2` < `S3`. Host kinds are `endpoint`, `server`, `compute`.
Provenance levels are `TAINTED` < `DERIVED` < `SYSTEM` < `TRUSTED`.

### 4.1 Genome

| Field | Type | Notes |
| --- | --- | --- |
| `genome_id` | str | Release name |
| `version` | int ≥ 1 | Strictly increasing (GOV-6) |
| `issued_at`, `not_before`, `expires_at` | int | Validity window (GOV-1) |
| `purpose` | str | Purpose statement shown to every principal |
| `principles` | str[] | Informative |
| `sight_ceilings` | {host kind: tier} | Upper bound per host kind (SEE-4) |
| `never_patterns` | str[] | Glob patterns added to the built-in never-list (SEE-5) |
| `artifacts` | {name, kind, sha256, size}[] | Allowlist (HIV-2) |
| `models` | {name, roles[]}[] | Model names allowed per role (`reader`, `planner`) |
| `action_classes` | ActionClass[] | §4.2 |
| `promotion` | {window_days, n_min, accept_permille_min, brier_permille_max, decay_days} | TRU-2, TRU-3 |
| `privacy` | {k_min, retention_days} | SEE-6, SEE-8 |
| `noise_budget_per_week` | int | MEA-3 |
| `max_cert_lifetime_s`, `max_grant_lifetime_s` | int | GOV-9 |
| `hive` | {max_frame_bytes, clock_skew_s} | HIV-4, HIV-9 |

### 4.2 Action class

| Field | Type | Notes |
| --- | --- | --- |
| `name` | str | e.g. `logs.compress_old` |
| `kind` | `report` · `propose` · `act` | Minimum rung 1 · 2 · 3 (ACT-8) |
| `max_rung` | 0–4 | Ceiling for promotions (GOV-11) |
| `reversible` | bool | Irreversible classes never reach rung 4 (ACT-2) |
| `undo_window_s` | int | ACT-6 |
| `params` | {name: {type, min_provenance}} | `type` ∈ `str`, `int`, `path`; INJ-6 |
| `envelope` | {name: {min?, max?, within_managed_dirs?}} | ACT-4 |

### 4.3 Certificate

`serial` (hex), `ribosome_id`, `host_id`, `host_kind`, `role`, `principal_id`, `sign_key` (Ed25519),
`kx_key` (X25519), `clearance` (tier or null), `serves_inference` (bool), `issued_at`, `expires_at`.
`ribosome_id` = `"r-" + kid(sign_key)`.

### 4.4 Seed

| Field | Content |
| --- | --- |
| `ribosome_id`, `host_id`, `host_kind`, `issued_at` | Identity |
| `what` | `{host_element, realizes[]}` — the host's place in the architecture |
| `who` | `{principal_id, principal_name, principal_kind, role, principal_key}` |
| `why` | `[{goal, outcome, indicator}]` — from the motivation layer |
| `bounds` | `{sight_max, managed_dirs[], memory_limit_mb, cpu_backoff_percent}` |
| `missions` | `[{work_package, description}]` |

### 4.5 Other bodies

| Kind | Fields |
| --- | --- |
| `revocation_list` | `seq`, `issued_at`, `revoked_serials[]` |
| `rung_grant` | `grant_id`, `ribosome_id`, `action_class`, `rung`, `issued_at`, `expires_at`, `ledger_seq` |
| `principal_approval` | `approval_id`, `ribosome_id`, `action_class`, `rung`, `issued_at` |
| `action_approval` | `approval_id`, `ribosome_id`, `action_id`, `action_class`, `params_digest`, `issued_at`, `expires_at` |
| `sight_grant` | `grant_id`, `ribosome_id`, `issued_at`, `sources[{source_id, kind, location, tier, profile}]`; kind ∈ `system`, `git`, `logfile`, `maildir` |
| `halt_order` | `halt_id`, `issued_at`, `scope{all, ribosome_ids[], host_kinds[]}`, `wipe`, `reason` |
| `resume_order` | `resume_id`, `halt_id`, `issued_at` |
| `fact` | `fact_id`, `writer`, `subject_host`, `kind`, `observed_at`, `data{}`; kind ∈ `node`, `service`, `listen`, `flow` |

`params_digest` = hex SHA-256 of the canonical encoding of the action's parameter values.

## 5 Hive protocol (IF-2)

**Connection.** TCP. The client sends exactly one frame; the server answers with zero or more
frames and closes. **Frame** = 4-byte unsigned big-endian length `L`, then `L` bytes of canonical
JSON of a signed object of kind `hive_message` with `cert` set. `L` above `max_frame_bytes` is
rejected without reading the body (HIV-9).

**Message body.** `{msg_id: 32 hex, type, sender: ribosome_id, sent_at: int, payload: {...}}`.

| Type | Payload | Response |
| --- | --- | --- |
| `HAVE` | `{artifacts: [sha256]}` | none |
| `WANT` | `{sha256, offset, length}` | `CHUNK` frames or `ERROR` |
| `CHUNK` | `{sha256, offset, total_size, data: b64u}` | — |
| `ADVERT` | `{accepts_inference, clearance, models[], queue_len, hive_host, hive_port}` | none |
| `INFER_REQUEST` | `{request_id, model, classification, eph_pub, nonce, ciphertext, deadline}` | `INFER_RESULT` |
| `INFER_RESULT` | `{request_id, status: ok · refused · error, nonce, ciphertext, reason}` | — |
| `RELAY` | `{object: signed object}` with kind `genome`, `halt_order`, `resume_order`, `revocation_list` | none |
| `ERROR` | `{code, detail}` | — |

**Verification order** (normative; the first failure rejects the frame):

1. Length ≤ `max_frame_bytes`.
2. Parse canonical JSON; validate the signed-object envelope.
3. Verify `cert` under a CA key of the anchor; check its validity window and revocation list.
4. Check `body.sender == cert.ribosome_id`; verify the message signature with `cert.sign_key`.
5. Validate the payload against the schema of `type`, unknown fields forbidden (INJ-3).
6. Check `|sent_at − now| ≤ clock_skew_s` and that `msg_id` is unseen. Ids stay cached for the whole window; a cache full of fresh ids refuses new messages (HIV-4, HIV-11).
7. Dispatch. A `RELAY` object is verified again against the anchor on its own terms (HIV-10).

**Inference encryption (CRY-3).** The requester generates an ephemeral X25519 key, computes the shared
secret with the host's `kx_key`, and derives two 32-byte keys with HKDF-SHA-256 (salt =
`request_id` bytes; info = `ribosome/infer/req` and `ribosome/infer/resp`). Payloads are AES-256-GCM with a
random 12-byte nonce and associated data `request_id ‖ model ‖ classification`. Request plaintext:
`{system, prompt, max_tokens, json_mode}`; response plaintext: `{text}`.

**Every node advertises.** Non-compute nodes send `ADVERT` with `accepts_inference = false`, so that
peers learn each sender's hive address and can exclude the source when relaying (HIV-5). An advert
that claims inference service or a clearance beyond the sender's certificate, or whose signed
`hive_host` differs from the connection's source address, is ignored (HIV-11). A node bound to
all interfaces must be configured with an explicit `advertise_host`.

## 6 Governance API (IF-3)

Base path `/v1`. Request and response bodies are JSON. Errors return `{"error": code, "detail": str}`
with an HTTP status of 400, 401, 403, 404 or 409.

**Transport.** Across hosts the API is served over TLS 1.2 or later (`ribosome gov serve --tls-cert
--tls-key`). The development set-up issues one self-signed certificate for the plane's addresses
(`ribosome gov tls-cert --host <address>`); ribosomes and operators pin it (`enrol` and `gov op
--ca-file`, then `[governance] ca_file` in the ribosome's configuration) and trust nothing else for
the plane. Its fingerprint is published out of band with the anchor's. Each request has 30 s to
complete its handshake and send its request (RIB-TR-016 TR-M3).

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `GET /v1/anchor` | none | Trust anchor and its fingerprint |
| `GET /v1/genome` | none | Latest signed Genome |
| `GET /v1/revocations` | none | Latest signed revocation list |
| `GET /v1/orders` | none | Signed halt and resume orders |
| `POST /v1/enrol` | enrolment token | `{token, host_id, sign_key, kx_key}` → `{certificate, seed, sight_hint}` |
| `POST /v1/request` | signed `gov_request` | Ribosome operations (below) |
| `POST /v1/operator/<op>` | bearer operator token | Operator operations (below) |

`gov_request` body: `{op, request_id, sent_at, args}`; replayed `request_id`s and stale `sent_at` are
rejected.

**Renewal after expiry (GOV-12).** A request signed under an expired certificate is accepted only if
its op is `renew`, the certificate expired less than 30 days ago, it is not revoked, and it is the
latest certificate issued to that ribosome. Every other op requires a currently valid certificate.

**Certificates and revocation (GOV-13).** Only the latest certificate issued to a ribosome may make
requests (renewal also accepts the one before it). Revocation is per ribosome: revoking any serial,
or naming a ribosome id in `revoke`, adds every certificate ever issued to that ribosome to the list.

**Grants (GOV-14).** `fetch_grants` returns one grant per action class, rung 0 included, each with
a fresh `ledger_seq`. A ribosome keeps the highest sequence per class and ignores older grants.

**Facts are signed at publication**, with the certificate current at that moment, not when they are
sensed; a renewal between sensing and publication therefore cannot invalidate them.

| Ribosome op | Args → result |
| --- | --- |
| `renew` | `{}` → `{certificate}` |
| `publish_facts` | `{facts: [signed fact]}` → `{accepted, rejected}` |
| `contribute_usage` | `{contributions: [{role, service, period}]}` → `{stored}`; the plane derives the distinct-contributor token from the authenticated ribosome and the period under its own secret (SEE-8) |
| `report_events` | `{events: [{event_id, action_class, type, confidence_permille, at}]}` → `{stored}` |
| `promote` | `{approval: signed principal_approval}` → `{grant}` or error |
| `fetch_grants` | `{}` → `{grants: [signed rung_grant]}` |
| `anchor_audit` | `{seq, head}` → `{stored}` |
| `catalog` | `{}` → `{services: [{host_id, port, service}]}` |

Event types: `proposal_accepted`, `proposal_rejected`, `action_succeeded`, `action_failed`,
`action_undone`, `incident`.

| Operator op | Purpose |
| --- | --- |
| `enrol_token` | Issue a one-time token bound to host id, host kind, role and principal |
| `publish_genome` | Store a signed Genome after verifying it |
| `publish_order` | Store a signed halt or resume order |
| `revoke` | Add serials to the revocation list and re-sign it |
| `set_target` | Store the authored target model |
| `baseline_xml` | Return the ArchiMate export |
| `gaps` | Return the gap analysis |
| `ledger` | Return evidence and eligibility for a ribosome |

## 7 Mirror (IF-4)

Listens on `127.0.0.1` only. Every request except sign-in needs the session cookie; every POST
also carries the per-process CSRF token; every response carries
`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self';
frame-ancestors 'none'`.

| Path | Function |
| --- | --- |
| `GET /login?key=…` | Sign-in: the key is shown only to the principal by `ribosome run`; sets an HttpOnly, SameSite=Strict session cookie (MIR-3) |
| `GET /` | Stage, rungs per class, sight, notifications |
| `GET /records` | Every stored record; delete and pin |
| `GET /proposals` | Open and decided proposals; accept, reject with reason |
| `GET /actions` | Action journal; undo, flag incident |
| `GET /approvals` | Pending approvals; approve with passphrase |
| `GET /trust` | Eligibility per class; request promotion with passphrase |
| `POST /sight/lower`, `POST /pause`, `POST /unpause` | Reduce sight; pause or unpause the ribosome |

## 8 ArchiMate export (IF-5)

Open Exchange Format, namespace `http://www.opengroup.org/xsd/archimate/3.0/`. Identifiers are
`id-` followed by hex.

| Source | Element or relationship |
| --- | --- |
| `node` fact | `Node` |
| `service` fact | `SystemSoftware`, composed into its `Node` (`Composition`) |
| `listen` fact | `TechnologyInterface`, composed into its `Node` |
| `flow` fact resolved to another host's listening port | `Serving` from the server's `Node` to the client's `Node`, named by protocol and port |
| Released usage aggregate | `BusinessRole`, `ApplicationService`, `Serving` service → role |
| Target model | Element types as authored, including motivation types |

**Views.** The export carries diagrams (`views/diagrams/view`, `xsi:type="Diagram"`), because a model
without views imports into an ArchiMate tool with nothing to open:

| View | Content and layout |
| --- | --- |
| Baseline overview | Every element that is not composed into a host. Bands top to bottom: strategy, motivation, business, application, technology, implementation. Within a band an element is drawn below the elements it serves, so Serving connections point upwards; cycles are broken by ignoring the closing edge. Connections are routed orthogonally through the channels between layers and through gaps reserved where they pass a layer, so no connection crosses a box. |
| Host *name* | The host's `Node` with its composed parts nested inside it (nesting shows the `Composition`; no connection is drawn for it), one row group per element type, and the hosts it serves or is served by beside it. |

Coordinates are absolute, also for nested nodes and bendpoints, as the format requires. No bendpoint
lies on a box border: tools anchor a connection by projecting its nearest bendpoint onto the box,
and a bendpoint on the border leaves the arrowhead without a direction. Layout code:
`ribosome/governance/diagram.py`. Verified by import into Archi 5.12 (`tests/integration/test_archi_import.py`).

## 9 Model runtimes (IF-6)

| Provider | Call |
| --- | --- |
| (all) | `generate(system, prompt, max_tokens, json_mode, classification)`; `classification` is the tier of the content in the prompt (SEE-11), defaulting to S3 |
| `ollama` | `POST {url}/api/generate` with `{model, prompt, system, stream: false, think: false, format: "json"?}`; `think` may be configured as `true` or as a reasoning level `"low"`, `"medium"` or `"high"` for models that cannot turn reasoning off, such as gpt-oss (RIB-TR-013 TR-F1, TR-F7); any other value is a configuration error |
| `openai` | `POST {url}/v1/chat/completions` with `{model, messages, max_tokens}` (llama.cpp server) |
| `stub` | Deterministic, offline; used by tests |
| `hive` | Brokered to a compute host over IF-2. Output is TAINTED (INJ-9), so this provider is for the reader only; the planner's model must be local |

**Where a runtime may be (SEE-2, SEE-12).** `ollama` and `openai` runtimes on the loopback
interface (`127.0.0.0/8`, `::1`, `localhost`) receive any tier. A runtime anywhere else is a
plaintext egress path and receives S0 content only; a request above S0 is refused before any
connection is made, and the reader records `reader_model_refused`. Configuration cannot clear a
remote runtime (a `clearance` key is rejected). To use a model server on another host, run a
compute ribosome on that host, serving the model from its own loopback interface, and point the
reader at it through the hive:

```toml
# on the model server (a compute ribosome: its certificate has serves_inference and a clearance)
[hive]
enabled = true
listen_host = "0.0.0.0"
advertise_host = "10.0.0.30"
[hive.serve."gemma4:31b"]           # the recommended reader model (RIB-TR-013 section 6)
provider = "ollama"
url = "http://127.0.0.1:11434"
model = "gemma4:31b"

# on each ribosome whose reader uses it
[hive]
enabled = true
peers = ["10.0.0.30:8741"]
[models.reader]
provider = "hive"
model = "gemma4:31b"   # a name the compute ribosome serves
```

`ribosome demo --ollama URL --model NAME` serves a model from the demo's compute host. All demo
ribosomes run on one machine, so that runtime is remote; the demo clears it in code because its
content is synthetic.

## 10 Ribosome home directory (IF-7)

| Path | Content | Protection |
| --- | --- | --- |
| `anchor.json` | Trust anchor | Integrity by fingerprint |
| `certificate.json`, `seed.json` | Signed objects | Signatures |
| `keys/sign.key`, `keys/kx.key` | Private keys | Store-key protection (PRV-1) |
| `keys/principal.key` | Principal private key | scrypt + AES-256-GCM (CRY-4) |
| `store.db` | Encrypted records and state | AES-256-GCM per record (CRY-2) |
| `store.key` | Store key | DPAPI or owner-only file (PRV-1) |
| `audit.jsonl` | Hash-chained audit log | Hash chain (AUD-2) |
| `audit.jsonl.lock` | Lock taken by every process for each append, so that the running ribosome and the principal's commands continue one chain (RIB-TR-015 TR-V2) | — |
| `governance-ca.pem` | The governance plane's TLS certificate, pinned at enrolment (`[governance] ca_file`) | Integrity by fingerprint |
| `mirror-login.url` | The Mirror sign-in link of the running ribosome, rewritten at each start; printed only to an interactive terminal (MIR-3, RIB-TR-015 TR-V1) | Owner-only file |
| `artifacts/<sha256>` | Allow-listed artifacts | SHA-256 (HIV-2) |
| `config.toml` | Local configuration | Not security-relevant |
