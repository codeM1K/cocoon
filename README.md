<p align="center">
  <img src="docs/assets/ribosome-banner.svg" alt="Ribosome: governed agents, one per host, that earn the right to act" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11%2B-0d9488?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/tests-155%20passing-0d9488?style=flat-square" alt="155 tests passing">
  <img src="https://img.shields.io/badge/requirements%20traced-108%2F108-0d9488?style=flat-square" alt="108 of 108 requirements traced">
  <img src="https://img.shields.io/badge/coverage-89%25-0d9488?style=flat-square" alt="89% line coverage">
  <img src="https://img.shields.io/badge/ruff%20%2B%20mypy%20strict-clean-0d9488?style=flat-square" alt="ruff and mypy strict clean">
  <a href="docs/diagrams/README.md"><img src="https://img.shields.io/badge/diagrams-Archify-0d9488?style=flat-square" alt="Diagrams made with Archify"></a>
  <a href="#-license"><img src="https://img.shields.io/badge/license-AGPL--3.0%20%2B%20CC%20BY--SA-0d9488?style=flat-square" alt="AGPL-3.0 for code, CC BY-SA 4.0 for documentation"></a>
  <img src="https://img.shields.io/badge/stage-pilot%20phase%204%20running-f59e0b?style=flat-square" alt="Pilot phase 4 running">
</p>

<p align="center">
  <b>One governed agent per host.</b> It serves whoever the host belongs to, keeps the enterprise
  architecture model true, and earns the right to act, one action class at a time.<br>
  Authority stays with people. Observed content is never an instruction. Graduation means earned trust.
</p>

<p align="center"><sub>Formerly <b>Cocoon</b>; renamed on 2026-12-03, see the <a href="CHANGELOG.md">changelog</a>.</sub></p>

<p align="center">
  <a href="#-why-ribosome">Why</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-verified-not-just-specified">Evidence</a> ·
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-run-it-for-real">Run it for real</a> ·
  <a href="#-documentation">Documentation</a>
</p>

---

## ✨ Why Ribosome

Most "AI agents" are given authority on day one and asked to behave. Ribosome turns that around.

| Principle | What it means |
| --- | --- |
| 🛡️ **Content is never an instruction** | Only the *reader* ever sees untrusted text (commits, logs, mail). The *planner* that proposes actions sees opaque references and enumerated facts, never the text itself, so a planted instruction has nothing to steer. A deliberately obedient model in the reader still cannot cause an action ([INJ-7](docs/03-srs.md)). |
| 📈 **Trust is earned, one rung at a time** | Every action class starts at rung 0. A rung is granted by a signed ledger only on evidence (acceptance, calibration, no incidents) *and* the principal's signature. An incident demotes at once. |
| ✍️ **Authority stays with people** | Sight grants, promotions and approvals are signed by the principal; Genomes and halts by key holders with thresholds. The ribosome cannot promote itself. |
| 🔒 **Private by construction** | Sources are tiered S0 to S3; content above S0 leaves a host only end-to-end encrypted, to a compute host cleared for it. The local store is encrypted per record and crypto-shredded on a wipe. |
| 🗺️ **Architecture that stays true** | What ribosomes discover (nodes, services, listeners, flows) flows into an ArchiMate model you can open in Archi. |
| 🛑 **A real emergency stop** | A signed halt floods the hive and survives restarts; a halted ribosome acts on nothing and serves nothing. |

## 🧭 How it works

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/how-it-works-dark.svg">
  <img src="docs/diagrams/how-it-works-light.svg" alt="How a ribosome works on one host: sources, sensors and reader in an untrusted zone, then planner, action gateway and handlers; Mirror, authority state, governance plane and compute ribosome" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/how-it-works.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

* **Reader / planner split** ([ADR-0004](docs/adr/0004-reader-planner-split.md)). Untrusted content is a
  type of its own; the planner and the gateway reject it outright. Model output is TAINTED and
  never becomes an action parameter.
* **Asymmetric authority** ([ADR-0007](docs/adr/0007-asymmetric-authority.md)). Lowering sight,
  pausing and halting need no signature; raising anything does.
* **Application-layer signatures** ([ADR-0003](docs/adr/0003-application-layer-signatures.md)).
  Every authority object is signed canonical JSON, checked against the trust anchor by the ribosome
  itself, whoever relays it.

### The trust ladder

| Rung | Mode | What the ribosome may do |
| :-: | --- | --- |
| **0** | Observe | Build its model; output only to the Mirror |
| **1** | Report | Notes and findings to the principal |
| **2** | Propose | Drafted changes a person applies |
| **3** | Act with approval | Execute after a per-action approval, signed and bound to the parameters |
| **4** | Act within envelope | Execute alone inside the Genome's envelope, notify, keep the undo |

Promotion is exactly one rung, on evidence from the trust ledger (by default at least 10 outcomes
in 30 days, 70% acceptance, calibrated confidence, no incidents) and the principal's signature.
Irreversible classes never reach rung 4.

### Lifecycle

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/lifecycle-dark.svg">
  <img src="docs/diagrams/lifecycle-light.svg" alt="Ribosome stages: INJECTED, INCUBATING, EMERGED, GRADUATE, with DORMANT, APOPTOSIS and Wiped" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/lifecycle.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

## 🔬 Verified, not just specified

Everything below was run, not assumed. Each report records what failed first and how it was fixed.

| What | Where | Result |
| --- | --- | --- |
| Unit, integration, system and adversarial tests | Windows 11, CPython 3.11 and 3.14 | **155 passed**, 2 skipped (platform-specific) |
| Requirements traceability ([RIB-RTM-012](docs/11-traceability-matrix.md)) | generated from test markers | **108 / 108** test-verified requirements covered |
| Prompt-injection suite with an obedient model ([INJ-7](docs/03-srs.md)) | in-process and 7 real models | no unapproved action in any run |
| Reader models on a **held-out** attack corpus ([RIB-TR-013](docs/12-reader-model-evaluation.md)) | Ollama, 7 models, 20 unseen techniques in 4 languages | `gemma4:31b`: **0 of 82** category and **0 of 120** summary take-overs |
| POSIX code paths ([RIB-TR-014](docs/13-linux-verification.md)) | Fedora 44 + systemd, Debian, CPython 3.11 and 3.14 | 3 defects found and fixed, incl. a link-swap escape |
| Hardened systemd services ([RIB-TR-015](docs/14-service-deployment.md)) | dedicated Ubuntu 26.04 VM | 8 defects found and fixed; `systemd-analyze security` 1.7 OK |
| Multi-host pilot ([RIB-TR-016](docs/15-multi-host-pilot.md)) | VM + shared GPU server | encrypted brokered inference, no content on the wire, nothing kept on the compute host; halts across hosts in 25 s through the hive; 2 more defects found and fixed |
| First graduation ([RIB-TR-018](docs/16-first-graduation.md)) | VM | **in progress** since 2026-12-03: `logs.compress_old` earning rung 4 from the principal's own decisions, about a month |
| Independent security review | [RIB-AD-005 §8.1](docs/04-architecture-description.md) | 11 findings, all fixed with regression tests |
| ArchiMate export | Archi 5.12 command line | validated against the Open Group schemas, views rendered |

<p align="center">
  <img src="docs/assets/archi-sample-host-view.png" alt="A host in the exported ArchiMate model, rendered by Archi: services, listeners and a flow to another host" width="88%"><br>
  <sub>The ArchiMate export as Archi renders it: a host with its services and listening ports, and a flow to another host (sample model). On a real host, every systemd service and listener appears.</sub>
</p>

## 🚀 Quick start

Requires CPython 3.11 or later; `git` on the PATH for git sources.

```sh
pip install -e .            # or: uv pip install -e .
ribosome demo --dir demo-run  # all four pilot phases on this machine, in about a minute
```

The demo starts a governance API on a loopback port, enrols a workstation, an application server
and a compute host, discovers this machine for real, earns rung 4 for log compression through the
normal loop, brokers encrypted inference and floods a halt through the hive. The discovered
baseline lands in `demo-run/baseline.xml`: in Archi, **File → Import → Open Exchange XML Model**.

With a real model served by the demo's compute host:

```sh
ribosome demo --dir demo-run --ollama http://<ollama-host>:11434 --model gemma4:31b
```

## 🚢 Run it for real

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/deployment-dark.svg">
  <img src="docs/diagrams/deployment-light.svg" alt="Deployment: key holders offline, governance host over pinned HTTPS, server, endpoint and compute host on the hive" width="100%">
</picture><br><sub>Interactive version: <a href="https://codem1k.github.io/ribosome/docs/diagrams/deployment.html">open it in your browser</a> · made with <a href="https://github.com/tt-a1i/archify">Archify</a></sub></p>

```sh
# governance host (development set-up; production keeps Genome and halt keys with key holders)
ribosome gov init --dir gov --enterprise "ACME" --url https://gov.example:8740
ribosome gov tls-cert --dir gov --host gov.example          # prints the TLS fingerprint
ribosome gov serve --dir gov --host 0.0.0.0 --port 8740 --tls-cert gov/tls/cert.pem --tls-key gov/tls/key.pem
ribosome gov op --url https://gov.example:8740 --ca-file gov/tls/cert.pem --token-file gov/operator.token \
  enrol_token --args '{"host_id":"ws1","host_kind":"endpoint","role":"Developer","principal_id":"p1",
                       "principal_name":"Pat","principal_kind":"person"}'

# each host: anchor, certificate and both fingerprints come from the governance host, out of band
ribosome enrol --home ~/.ribosome --gov https://gov.example:8740 --token <token> --host-id ws1 \
  --anchor anchor.json --fingerprint <anchor fingerprint> --ca-file cert.pem
ribosome principal grant --home ~/.ribosome --source repo:git:S2:/home/pat/project
ribosome run --home ~/.ribosome          # the Mirror on 127.0.0.1; its sign-in link is printed or filed
ribosome principal promote --home ~/.ribosome --class report.note --rung 1
```

<details>
<summary><b>Halt every ribosome, then lift the halt</b></summary>

```sh
ribosome gov halt-body --out halt.json --reason "drill"
ribosome gov sign --kind halt_order --in halt.json --key gov/keys/halt-1.key --out halt.signed.json
ribosome gov resume-body --halt-id <halt_id from halt.json> --out resume.json
ribosome gov sign --kind resume_order --in resume.json --key gov/keys/genome-1.key --out r1.json
ribosome gov sign --kind resume_order --in resume.json --key gov/keys/genome-2.key --out r2.json
ribosome gov combine --in r1.json r2.json --out resume.signed.json
# publish each with: ribosome gov op ... publish_order --args @<file holding {"order": ...}>
```
</details>

<details>
<summary><b>Linux servers: hardened systemd units</b></summary>

[`examples/systemd/`](examples/systemd/) holds units for the governance plane and the ribosome:
dedicated users, `ProtectSystem=strict`, no capabilities, a system-call filter, loopback-only
Mirror, a memory backstop. Under systemd the Mirror sign-in link is written to an owner-only file
(`mirror-login.url`), never to the journal; reach the Mirror through an SSH tunnel. A git
repository owned by another account is read only after the administrator trusts it for the
ribosome's user. Details in [RIB-TR-015 §6](docs/14-service-deployment.md).
</details>

<details>
<summary><b>Models</b></summary>

Configured in `~/.ribosome/config.toml` (`stub`, `ollama`, `openai` for a llama.cpp server, or
`hive` for a model served by a compute ribosome); see [examples/config.toml](examples/config.toml).
A model server on another host is used through a compute ribosome on that host: content above S0
never goes to another host in plaintext ([RIB-ICD-006 §9](docs/05-interface-control.md)). The
recommended reader model is **`gemma4:31b`** ([RIB-TR-013 §6](docs/12-reader-model-evaluation.md));
`gemma3:12b` where memory is short.
</details>

## 📚 Documentation

A full specification set, structured after the relevant ISO/IEC/IEEE standards
([conformance statement](docs/README.md#3-conformance-statement)).

| Start here | Requirements | Architecture & interfaces | Security, risk & life cycle | Verification |
| --- | --- | --- | --- | --- |
| [Concept baseline](docs/00-concept-baseline.md) | [Stakeholder requirements](docs/02-strs.md) | [Architecture description](docs/04-architecture-description.md) | [Security & privacy](docs/06-security-privacy.md) | [V&V plan & results](docs/09-verification-plan.md) |
| [Operational concept](docs/01-opscon.md) | [Software requirements](docs/03-srs.md) | [Interface control](docs/05-interface-control.md) | [AI risk & impact](docs/07-ai-risk-impact.md) | [Traceability matrix](docs/11-traceability-matrix.md) |
| [Glossary](docs/glossary.md) | [Quality requirements](docs/08-quality-requirements.md) | [Decisions (ADRs)](docs/adr/) | [Life cycle & CM](docs/10-lifecycle-cm.md) | [Test reports 013 to 016](docs/README.md#2-information-items) |

The [documentation map](docs/README.md) lists every item, the [diagram index](docs/diagrams/README.md)
every diagram (each one interactive, with links into the code), and the [changelog](CHANGELOG.md)
tells the story of how it all came together.

## 📁 Repository layout

```text
src/ribosome/
├── agent/        the ribosome: sensors, reader, planner, gateway, actions, Mirror, audit, store
├── governance/   the plane: Genome, CA, trust ledger, ArchiMate repository, HTTPS API
├── hive/         peer protocol, brokered inference, artifact distribution
├── schemas/      strict pydantic schemas for every signed object and message
├── cli.py        the `ribosome` command
└── demo.py       end-to-end demonstration
tests/            unit · integration · system · adversarial (incl. the injection suite)
tools/            traceability, reader-model evaluation, POSIX checks, Linux test image
docs/             specification set, test reports, ADRs, evidence
examples/         configuration, Genome, target model, systemd units
```

## 🔧 Development

```sh
python -m pytest            # unit, integration, system and adversarial tests (warnings are errors)
python tools/trace.py       # regenerates docs/11-traceability-matrix.md; fails on gaps
uvx ruff check src tests tools
uvx --with pydantic --with cryptography --with psutil --with pytest mypy src tools

# reader models: the injection suite with live readers, and their behaviour (RIB-TR-013)
RIBOSOME_LIVE_OLLAMA=http://<ollama-host>:11434 RIBOSOME_LIVE_MODELS=gemma4:31b \
  python -m pytest tests/adversarial/test_injection.py
python tools/reader_eval.py --ollama http://<ollama-host>:11434 --models gemma4:31b --corpus heldout

# diagrams: Archify only; sources and regeneration steps in docs/diagrams/README.md

# Linux: the suite and the POSIX checks in a container with systemd (RIB-TR-014)
podman build -t ribosome-linux-test -f tools/linux-test.Containerfile tools
python tools/posix_checks.py   # inside it, as a non-root user
```

## 🧪 Status

Baseline **0.1.0**, **pilot phase 4** running. Done: the specification set, the reference
implementation, verification on Windows and Linux, service deployment, reader-model evaluation,
brokered inference across hosts, and halt and resume drills across hosts
([RIB-TR-016](docs/15-multi-host-pilot.md)). Running since 2026-12-03: phase 4, the first
graduation on a real host, which takes about a month ([RIB-TR-018](docs/16-first-graduation.md)).
Next: the governance plane on a host of its own.

## 📜 License

Copyright © 2026 Aris Alamanos. See [NOTICE](NOTICE) for the details.

| What | Licence |
| --- | --- |
| Software: `src/`, `tests/`, `tools/`, `examples/` | [GNU Affero General Public License v3.0 or later](LICENSE) |
| Documentation and diagram sources: `docs/`, this README, the changelog | [Creative Commons Attribution-ShareAlike 4.0](LICENSE-docs) |
| Generated diagram viewers and images in `docs/diagrams/` | embed [Archify](https://github.com/tt-a1i/archify) (Apache-2.0) and JetBrains Mono (OFL-1.1) under their own terms |

If you run a modified Ribosome for others over a network, the AGPL asks you to offer them its
source. For use on other terms, such as inside a closed product, ask about a commercial licence.
Contributions are welcome under [CONTRIBUTING.md](CONTRIBUTING.md).
