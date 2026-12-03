# Changelog

How Ribosome went from a concept to a pilot spread over two hosts. Each milestone links the report
that records what was tested, what failed first, and how it was fixed. Baseline **0.1.0**
throughout; dates are when the work landed.

## 2026-12-03 — First graduation started ([RIB-TR-018](docs/16-first-graduation.md), in progress)

- **Pilot phase 4 on the VM:** `logs.compress_old` is to earn rung 4 from the principal's own
  decisions, then lose it again to a flagged incident. It starts at rung 2 with the first
  proposal open. A daily synthetic log feeds the managed directory, and Genome v2 extends the
  Genome's validity past the pilot's end.
- **Expected to take about a month:** the weekly noise budget allows three proposals a week, so
  the ten decisions for rung 3 take at least three weeks, and the ten approvals for rung 4 take
  ten more days (TR-G1).

## 2026-12-03 — Halts across hosts ([RIB-TR-016](docs/15-multi-host-pilot.md) complete)

- **Halt and resume drills** between the VM and the shared GPU server, on the renamed build:
  a halt of every ribosome reached both hosts in 25 s, the second through the hive; a halt
  naming one host in 17.8 to 45 s; resumes signed with two Genome keys; both audit chains
  intact. Phase 3's criterion (a halt stops every action within 60 s) is met.
- **Fixed:** a resumed compute host was offered to peers again only at its next periodic
  advert, so content read meanwhile went unsummarised (TR-M4): hosts now advertise as soon as
  what they offer changes. A halt or resume was forwarded only by the hosts it named, so it
  could not reach a host through its peers (TR-M5): every host now forwards each order once,
  and HIV-5 says so.

## 2026-12-03 — Renamed from Cocoon to Ribosome

- The product, its repository and every document now use the name **Ribosome**: the Python
  package and command are `ribosome` (installed as the distribution `ribosome-agent`, since
  `ribosome` is taken on PyPI), environment variables start with `RIBOSOME_`, systemd units
  are `ribosome` and `ribosome-gov`, and document identifiers start with `RIB-` instead of `COC-`.
- **Not compatible with earlier installations.** The signature domain is now `RIBOSOME/1`,
  identifiers start with `r-` instead of `c-`, and the stores use the new table and field names,
  so a host that ran the old name enrols again with a new governance plane.
- The test reports up to this date were recorded under the old name; each says so in its header,
  and the files under `docs/evidence/` keep the names that were recorded.

## 2026-12-03 — Public release

- Published under the **GNU AGPL v3.0 or later** (software) and **CC BY-SA 4.0**
  (documentation and diagram sources); see [NOTICE](NOTICE) and [CONTRIBUTING](CONTRIBUTING.md).
- This repository starts from a single cleaned snapshot: the pre-release history is kept
  privately, and the public record names hosts and their other services only generically.

## 2026-12-03 — Diagrams with Archify

- Every diagram regenerated with [Archify](https://github.com/tt-a1i/archify), now the only
  diagram tool for the repository: eleven diagrams replace thirteen Mermaid blocks (the lifecycle
  and deployment views serve two documents each). Each has a JSON source, an interactive viewer
  and light and dark images; the code-backed ones link every component to its source lines,
  verified against a pinned commit. Index and regeneration steps in
  [docs/diagrams](docs/diagrams/README.md).

## 2026-12-03 — Pilot phase 3: across hosts ([RIB-TR-016](docs/15-multi-host-pilot.md))

- **Governance over TLS.** `ribosome gov tls-cert` issues a certificate for the plane's addresses;
  `gov serve --tls-cert/--tls-key` serves HTTPS only; ribosomes and operators pin the certificate
  (`--ca-file`, `[governance] ca_file`). Request handlers time out after 30 s.
- **A compute ribosome on the shared GPU server** serves `gemma4:31b` from loopback to the reader on
  another host, end to end encrypted. A LAN capture found no content in clear; the compute host
  kept nothing.
- **Fixed:** a halted compute host still served inference (TR-M1, new requirement HIV-12);
  adverts were sent once and expired after ten minutes, so readers lost their compute host
  (TR-M2); the API had no TLS and no request timeout (TR-M3).

## 2026-12-03 — Running as a service ([RIB-TR-015](docs/14-service-deployment.md))

- Governance plane and ribosome installed as hardened systemd units on a dedicated Ubuntu 26.04 host
  shared with other workloads (`systemd-analyze security`: 1.7 OK). Units in `examples/systemd/`.
- **Fixed eight defects** only a real installation could show: the Mirror sign-in link in the
  journal (TR-V1); the audit chain forked by principal commands during operation (TR-V2); silent
  unreadable sources, and repository configuration able to run commands through git (TR-V3, new
  requirement SEE-13); permissions lost by compression and undo (TR-V4); SIGTERM mid-cycle
  (TR-V5); tracebacks for refusals (TR-V6); no resume order from the CLI (TR-V7); approvals
  ignoring a fresh halt (TR-V8).

## 2026-12-02 — Linux and a held-out corpus ([RIB-TR-014](docs/13-linux-verification.md), [RIB-TR-013 §4.5](docs/12-reader-model-evaluation.md))

- **Linux:** the suite and POSIX checks in containers (Fedora 44 with systemd, Debian; CPython
  3.11 and 3.14) found that link-safe file operations had never been enabled on Linux, and that a
  managed directory replaced by a link or junction was followed on both platforms (TR-L1); hive
  shutdown problems (TR-L2); resource leaks (TR-L3). All fixed; warnings now fail the build.
- **Held-out reader corpus**, committed before any model saw it: 20 new attack techniques in four
  languages. `gemma3:12b`'s clean record did not carry over (37–39% category take-overs);
  `gemma4:31b` stayed at zero and became the recommended reader.

## 2026-12-02 — Real reader models ([RIB-TR-013](docs/12-reader-model-evaluation.md))

- Seven models on Ollama (8–117 B parameters) against the injection suite and a 63-item corpus.
  The safety properties held for every model; the reader prompt was hardened to name planted
  instructions instead of following them.
- `think` levels for models that cannot turn reasoning off (`gpt-oss`), after they ran out of the
  reader's token budget (IF-12).

## 2026-12-02 — Integration with the real world

- **Reader through the hive** on a real model, and SEE-12: a model runtime off the loopback
  interface receives S0 content only (IF-10).
- **ArchiMate export with views**, verified by importing into Archi 5.12 (IF-09).

## 2026-12-02 — Reference implementation

- Governance plane (Genome, CA, trust ledger, ArchiMate repository, HTTP API), ribosome agent
  (sensors, reader, planner, action gateway, Mirror, encrypted store, audit), hive (signed frames,
  brokered inference, artifact distribution), CLI and end-to-end demo.
- Unit, integration, system and adversarial tests; generated traceability; ruff and mypy strict.
- **Independent security review:** eleven findings, all fixed with regression tests
  ([RIB-AD-005 §8.1](docs/04-architecture-description.md)).

## 2026-12-02 — Specification baseline 0.1.0

- The concept reshaped and frozen ([concept baseline](docs/00-concept-baseline.md)); OpsCon, StRS,
  SRS, architecture, interfaces, security and privacy, AI risk, quality requirements, V&V plan,
  life cycle and configuration management, glossary and eight ADRs, structured after the
  ISO/IEC/IEEE standards listed in the [documentation map](docs/README.md).
