# RIB-AIR-008 — AI Risk and Impact Assessment

| Field | Value |
| --- | --- |
| Document ID | RIB-AIR-008 |
| Structured after | ISO/IEC 23894:2023 (AI risk management), ISO/IEC 42001:2023 (AI system impact assessment), ISO/IEC 22989:2022 (concepts and terminology) |
| Baseline | Allocated 0.1.0 |

## 1 AI system description (ISO/IEC 22989 terms)

| Aspect | Description |
| --- | --- |
| AI system | Ribosome: an AI agent per host that perceives its environment through sensors and acts through a gated set of actions |
| AI components | Reader model (extraction and summarisation of untrusted content); planner model (optional drafting from trusted inputs and structured facts) |
| Models | Allow-listed language models served by llama.cpp, Ollama or a compute host; a deterministic stub for tests |
| Autonomy | Graded per action class (rungs 0–4); rung 4 limited to reversible actions inside declared envelopes |
| Human oversight | Principal approves sight, promotions and rung 3 actions; can pause, undo, flag incidents; key holders can halt |
| Learning | No online training. "Learning" is the accumulation of evidence in the trust ledger and of observations in the local store |

## 2 Risk management process

Risks are identified per ISO/IEC 23894:2023 from the risk sources below, analysed for likelihood and
consequence on a 1–3 scale, and treated by design controls traced to RIB-SRS-004. The register is
reviewed at every Genome release (RIB-LCM-011 §7).

| Risk source | Present in Ribosome |
| --- | --- |
| Level of automation | Yes — graded by rungs |
| Lack of transparency and explainability | Mitigated by evidence references and the Mirror |
| Complexity of environment | Yes — heterogeneous hosts and content |
| System life cycle issues | Model updates through the Genome allowlist |
| System hardware and software issues | Host protection controls |
| Technology readiness | Small local models may extract poorly (open question Q1) |

## 3 AI risk register

| ID | Risk | L | C | Treatment | Requirements | Residual |
| --- | --- | --- | --- | --- | --- | --- |
| AIR-01 | Injected content steers the agent to act | 3 | 3 | Reader quarantine, provenance, approvals | INJ-1..9 | Low |
| AIR-02 | Model hallucination produces a wrong proposal | 3 | 1 | Proposals are inert; evidence shown; acceptance tracked | MEA-1..4 | Low |
| AIR-03 | Wrong autonomous action damages a host | 2 | 3 | Rung 4 only for reversible classes in envelopes; undo; demotion | ACT-2..6, TRU-1 | Low |
| AIR-04 | Agent outputs used to evaluate workers | 2 | 3 | No per-person data leaves the host; purpose limitation | SEE-2, SEE-8, CON-02 | Medium (organisational) |
| AIR-05 | Over-reliance: principal approves without reading | 2 | 2 | Noise budget; evidence shown; approvals expire | MEA-3, ACT-3 | Medium |
| AIR-06 | Trust inflation by a compromised ribosome | 1 | 3 | Ledger-signed grants; principal approval for every promotion | GOV-4, TRU-4 | Low |
| AIR-07 | Model supply-chain compromise | 1 | 3 | Allowlist with hashes | HIV-2 | Low |
| AIR-08 | Miscalibrated confidence | 2 | 1 | Brier score gates promotion | TRU-2, TRU-6 | Low |
| AIR-09 | Disclosure of personal data through inference | 1 | 3 | End-to-end encryption; clearance; no retention | SEE-2, HIV-6, HIV-7 | Low |

## 4 AI system impact assessment (ISO/IEC 42001:2023)

| Affected party | Potential impact | Severity | Measures |
| --- | --- | --- | --- |
| Principal (employee) | Feeling surveilled; pressure to accept proposals | Medium | Consent per source, Mirror, deletion, pause, purpose statement, noise budget |
| Colleagues named in observed content | Their data observed on another's host | Medium | Retention, local-only processing, never published |
| Service owners | Unwanted change to systems | Medium | Approvals, envelopes, undo |
| Organisation | Breach through a new agent | High | Threat model controls; SOC visibility |
| Employee representatives | Purpose creep toward performance evaluation | High | Per-person data cannot leave the host; purpose change needs a new Genome and DPIA |

## 5 Regulatory position (EU AI Act)

Annex III point 4 classifies as high-risk AI systems intended to be used to monitor and evaluate the
performance and behaviour of persons in work-related relationships. Ribosome's intended purpose is
assistance to the principal; its design prevents per-person outputs from reaching anyone but the
principal. Whether this keeps a given deployment outside Annex III is a legal determination for the
deploying organisation's counsel and is not asserted here. A deployment that adds per-person
reporting changes the intended purpose and SHALL be treated as high-risk.

Human oversight measures: approvals, pause, undo, incident flag, halt, and the stage and rung display
in the Mirror. Transparency: the Mirror labels every model-generated text as produced by an AI model
and marks untrusted text.
