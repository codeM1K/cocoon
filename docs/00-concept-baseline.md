# RIB-CON-001 — Concept Baseline (informative)

| Field | Value |
| --- | --- |
| Document ID | RIB-CON-001 |
| Source | "Ribosome — A Reshaped Concept", Claude Docs, revision of 2026-12-02 (titled "Cocoon — A Reshaped Concept" until the product was renamed on 2026-12-03) |
| Status | Frozen as the input to RIB-SRS-004. Later changes go through RIB-LCM-011 §6 |

Ribosome is a governed hive of agents, one per host. Each serves the role of whoever the host belongs
to and helps keep the enterprise architecture model true. It earns the right to act one action
class at a time. This version keeps the original idea — directed generalists that become general
specialists — and rebuilds the rest around three changes: authority stays with people, observed
content is never an instruction, and graduation means earned trust.

## 1 What Ribosome is

Ribosome puts one small agent on every host an enterprise chooses. Each agent learns the role its host
plays and helps the person or service behind that role. Together the agents form a hive that shares
models, compute and verified facts, under one human-held authority.

What it is not:

- Not covert. Every ribosome is registered, signed and visible to the security team.
- Not a monitoring tool. It works for the person on its host and never reports on them.
- Not autonomous by default. It starts with no right to act and earns each right separately.
- Not a replacement for the CMDB, the architecture repository or the deployment pipeline.

| Term | Meaning |
| --- | --- |
| Ribosome | The agent on one host. Starts as a directed generalist and becomes a general specialist. |
| Seed | What one ribosome is given at birth: What, Who, Why and Bounds. |
| Genome | The enterprise-wide signed policy every ribosome carries. Changes only through a human-signed release. |
| Embryo | The bootstrap function: enrols hosts and writes first Seeds. Its work shrinks as Seeds come from discovery. |
| Hive | The peer-to-peer layer between ribosomes. Models, compute and facts move through it; authority does not. |
| Principal | The person (endpoint) or service owner (server) a ribosome works for. |
| Sight | What a ribosome may observe, set in tiers and granted by its principal. |
| Rung | A level of trust for one class of action. |
| Graduate | A ribosome trusted to act on its own (rung 4) in at least one action class. |
| Mirror | The principal's view of everything their ribosome has seen, inferred and proposed. |
| Apoptosis | The signed halt. Every ribosome that receives it stops, and wipes its state if told to. |

## 2 Design principles

1. **P1 Serve a role, not the mesh.** Every capability traces to a role it helps.
2. **P2 Work for the principal, never report on them.** Per-person data goes only to that person.
3. **P3 See richly, share sparingly.** Deep local observation; typed, minimal, classified egress.
4. **P4 Content is data, never instructions.** Nothing a ribosome reads changes what it may or is asked to do.
5. **P5 Trust is earned per action class, and can be lost.**
6. **P6 Decentralise the work, not the authority.**
7. **P7 Visible by design.** No stealth.
8. **P8 One writer per fact.** No consensus problem.
9. **P9 Fail toward less authority.**

## 3 The enterprise loop

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/concept-loop-dark.svg">
  <img src="diagrams/concept-loop-light.svg" alt="The enterprise loop: ribosomes report facts to the baseline, gap analysis against the target, missions back to ribosomes" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/concept-loop.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

| ArchiMate layer | Supplied by | What is captured |
| --- | --- | --- |
| Motivation | Architects only | Drivers, goals, outcomes and principles; never inferred |
| Business | Endpoint ribosomes at S1, aggregated | Which application services each role uses, groups of 5 or more |
| Application | Server ribosomes at S0, plus configuration | Components, interfaces, data flows |
| Technology | Server and endpoint ribosomes at S0 | Nodes, system software, networks, flows |

## 4 Architecture

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/concept-architecture-dark.svg">
  <img src="diagrams/concept-architecture-light.svg" alt="Governance plane (Embryo, Genome, Repository, Trust ledger, Halt) and the hive of server, endpoint and compute ribosomes" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/concept-architecture.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

Losing the governance plane stops change, not work: ribosomes keep their current rights until their
Genome expires, then drop to rung 1.

## 5 Inside a ribosome

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/concept-ribosome-dark.svg">
  <img src="diagrams/concept-ribosome-light.svg" alt="Inside a ribosome: untrusted content to the reader, typed facts to the planner, requests to the action gateway" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/concept-ribosome.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

## 6 Sight tiers

| Tier | Observes | Granted by | May leave the host as |
| --- | --- | --- | --- |
| S0 System | Processes, services, packages, ports, flow metadata | Genome default | Typed, non-personal architecture facts |
| S1 Work metadata | File, commit, ticket, pipeline metadata | Principal, opt-in | Role-level aggregates, groups of 5 or more |
| S2 Work content | Code, documents, logs in declared sources | Principal, per source | Inference payloads to a cleared compute host |
| S3 Communications | Email or chat content from declared sources | Principal, per source | Same as S2 |
| Never | Credentials, keystrokes, screens, personal folders | Nobody | Nothing |

## 7 Trust and graduation

| Rung | Name | Allowed |
| --- | --- | --- |
| 0 | Observe | Build a model; output only to the Mirror |
| 1 | Report | Notes and findings to the principal |
| 2 | Propose | Drafted changes a person applies |
| 3 | Act with approval | Execute after per-action approval |
| 4 | Act within envelope | Execute alone inside a pre-approved envelope, notify, keep undo |

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/concept-trust-dark.svg">
  <img src="diagrams/concept-trust-light.svg" alt="Trust and graduation: Injected, Incubating, Emerged, Graduate, Dormant and Apoptosis" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/concept-trust.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

Eligibility for promotion in an action class over a rolling window:
`eligible = (n ≥ n_min) ∧ (a ≥ θa) ∧ (f = 0) ∧ (B ≤ θB)` where n is volume, a acceptance or success
rate, f attributed incidents and B the Brier score of stated confidence.

## 8 Pilot path (summary)

1. One ribosome on one workstation, rungs 0–2, with an injection suite.
2. Architecture discovery on 3–5 servers, exported in the ArchiMate exchange format.
3. The hive: peer-to-peer distribution, brokered inference, halt drill.
4. First graduation of one reversible action class (compressing old log files) to rung 4.

The concept's 18 normative requirements (GOV-1…AUD-1) are carried into RIB-SRS-004 unchanged in
intent and extended there.
