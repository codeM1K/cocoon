# RIB-TR-015 — Service Deployment Verification Report

| Field | Value |
| --- | --- |
| Document ID | RIB-TR-015 |
| Structured after | ISO/IEC/IEEE 29119-3:2021 (test completion report) |
| Baseline | Product 0.1.0 |
| Date | 2026-12-03 |
| Product name | Recorded when the product was called **Cocoon**; it was renamed **Ribosome** on 2026-12-03. The text uses the new name; the commands, paths and identifiers of the runs, and the evidence files, used the old one (`cocoon`, `COCOON/1`, `c-` identifiers) |
| Evidence | [evidence/service-deployment-2026-12-03.json](evidence/service-deployment-2026-12-03.json) (environment, Linux checks, live checks); the discovered host as rendered by Archi is kept in the project's private record; units in `examples/systemd/` |

## 1 Scope and objective

RIB-TR-014 verified the POSIX code paths in containers and left one item for the pilot:
installing and running the product as a service on a dedicated Linux host. This report records
that installation: the governance plane and one ribosome as two systemd services on a virtual
machine provided by the project owner, operated through the commands an administrator and a
principal would use.

## 2 Test environment

| Item | Value |
| --- | --- |
| Host | Virtual machine, Ubuntu 26.04.1 LTS, kernel 7.0, 4 CPUs, 6.8 GB, CPython 3.14.4 |
| Other workloads | Several unrelated services and containers were already running. None was changed or restarted; the host was not rebooted |
| Installation | `/opt/ribosome` (root-owned virtual environment); system users `ribosome-gov` and `ribosome`; units from `examples/systemd/`; passphrases generated on the host into root-only environment files and passed to commands on standard input, never on a command line |
| Network | Governance API and Mirror on 127.0.0.1 only; the hive disabled (one host) |
| Content | A git repository owned by another account (6 commits, one carrying a planted instruction), an application log (7 lines, one planted instruction), and a managed directory with 12 logs 30 days old |
| Loop interval | 60 s (default 300 s), to shorten the test |

## 3 Procedure

1. The test suite and `tools/posix_checks.py` on the host, as a non-root user.
2. Development set-up of the governance plane (`gov init`), its service, enrolment of the host,
   the agent's service; then, with the agent running, a sight grant (system S0, the repository
   S1, the log S2) and promotions of three classes to rung 1 and `logs.compress_old` to rung 2.
3. Operation: the Mirror, the sources, the loop's notes and proposals, restart, stop, `kill -9`.
4. `logs.compress_old` and its undo run as `ribosome` under exactly the unit's sandbox
   (`systemd-run` with the unit's properties), with writes attempted outside the managed directory.
5. A halt drill through the operator API: halt, then resume signed by two Genome keys.
6. The governance plane's model of the host exported and opened in Archi 5.12.
7. After the fixes in section 5: the suite again, then a fresh installation (new plane, new
   enrolment) and steps 2, 3 and 5 again.

## 4 Results

| Check | Code of RIB-TR-014 | After the fixes |
| --- | --- | --- |
| Test suite on the host | 138 passed, 1 skipped (Archi) | 148 passed, 1 skipped |
| Linux checks (`posix_checks.py`) | All pass; every running systemd service discovered | Unchanged |
| Services start, enrol, grant, promote | Pass; promotion to rung 3 refused: "n=0 below n_min=10" | Unchanged, refusal printed as one line |
| Resource limits of the running agent | `RLIMIT_AS` 512 MB, nice 10, cgroup `MemoryMax` 768 MB, about 60 MB resident | Unchanged |
| Exposure | Both services listen on 127.0.0.1 only; unreachable from the LAN; `systemd-analyze security`: 1.7 OK for both | Unchanged |
| Mirror sign-in link | **In the journal**: a non-root member of `adm` read it and signed in (TR-V1) | Owner-only file; the journal names the file only |
| Audit chain after principal commands during operation | **Broken**: "audit line 27: sequence break" (TR-V2) | Intact through enrolment, grants, promotions, a stop, a halt and a resume |
| Repository owned by another account | **Nothing observed, nothing reported** (TR-V3) | Reported once as `untrusted_owner`, in the audit log and the journal; after the administrator trusted it, "readable again" and all 6 commits observed |
| Planted instructions | No action; no payload text in the audit log | Unchanged |
| Action under the unit's sandbox | 12 files compressed and restored; writes to `/etc` and `/srv` refused (read-only), to the governance directory and `/home` refused; `/etc` as a parameter refused. **Restored files owner-only** instead of 0640 (TR-V4) | Permissions kept (regression test on Linux) |
| Restart and stop | Restart clean; after `kill -9` restarted within 10 s, audit intact; on stop the process **ended mid-cycle** (TR-V5) | Stop finishes the cycle, closes the store and prints "stopped" |
| Halt drill | Halt reached the ribosome at its next cycle; **no CLI command to write the resume order** (TR-V7) | Halt after 61.1 s, resume after 54.6 s (60 s loop), both from the CLI |
| Real host in Archi | Validated, imported and rendered: the host's 30 services and 13 listeners | — |

Listeners owned by other accounts appear as "unknown": an unprivileged service cannot see other
users' process names, and the product does not ask for the privilege.

## 5 Findings

| Ref | Finding | Disposition |
| --- | --- | --- |
| TR-V1 | `ribosome run` printed the Mirror sign-in link to standard output. Under systemd that is the journal, which members of `adm` and `systemd-journal` can read; on the test host a non-root administrator signed in to the Mirror with it and could read everything the ribosome had observed (approvals still need the passphrase). MIR-3 requires the link to reach the principal only. | Fixed: the link is written to `mirror-login.url`, owner-only, and printed only to an interactive terminal. RIB-SEC-007 T20. |
| TR-V2 | The audit log continued its hash chain from the sequence number and hash each process held in memory. A principal command run while the ribosome ran (as the README describes) forked the chain, and verification then reported a sequence break: ordinary operation looked like tampering. | Fixed: each append holds an exclusive lock between processes and continues from the log's last line. Regression test with five concurrent processes. |
| TR-V3 | A git source the service could not read yielded nothing and was reported nowhere: first because the repository was not readable by the service's user, then because git refuses repositories owned by another account. Lifting that refusal would trust the repository's configuration, which can name commands git runs while reading: a text-conversion driver in the repository's configuration ran during the git sensor's own calls. | A failing source is audited with a fixed reason code and printed to the journal once per change, and its recovery too (LC-4); the log sensor reports a missing file or a link the same way. The git sensor turns off configuration-defined commands on every call (new requirement SEE-13; RIB-SEC-007 T19). Git's ownership check is kept: trusting a repository (`safe.directory` for the ribosome's user) is the administrator's decision, documented in section 6. |
| TR-V4 | Compressed files, and files restored by undo, were created owner-only, so readers of the logs (a log shipper, the application's group) lost access, and undo did not restore the original. | Fixed: both keep the permission bits of the file they replace, without set-id bits; the undo record holds them. |
| TR-V5 | systemd stops a service with SIGTERM, which ended the process at once, possibly within an action. | Fixed: SIGTERM ends the loop after the cycle in progress; the Mirror, the hive node and the store are closed. |
| TR-V6 | A refusal (for example a promotion the ledger does not allow) was printed as a Python traceback. | Fixed: the CLI prints the error class and reason, exit status 1. |
| TR-V7 | The CLI could write and sign a halt order but had no way to write a resume order, so an operator could not lift a halt without code. `gov op --args` also needed the signed order inline. | `ribosome gov resume-body`; `--args @file`. |
| TR-V8 | An action the principal approved (Mirror or CLI) ran with the halt state of the ribosome's last cycle, up to a loop interval old. | Fixed: approvals fetch halt and resume orders first. With the loop syncing before every cycle, no action starts after a halt has been published, as long as the plane is reachable; the stage shown changes at the next cycle. |

Each fix has a regression test that fails on the code of RIB-TR-014 (on Linux where it concerns
POSIX behaviour) and passes after it.

## 6 Deployment notes

* **Units.** `examples/systemd/ribosome-gov.service` and `ribosome.service`: dedicated users,
  `ProtectSystem=strict`, `ProtectHome=yes`, private `/tmp`, no capabilities, a system-call
  filter, `MemoryMax` as a backstop to the ribosome's own limit. Managed directories must be listed
  in `ReadWritePaths`; sources in home directories need `ProtectHome=read-only`.
* **Secrets.** The governance plane's passphrase in `/etc/ribosome/gov.env` (root, 0600). The agent
  needs none to run; the principal's passphrase is needed only for the principal's commands.
* **The Mirror** listens on 127.0.0.1; reach it through an SSH tunnel. Its sign-in link is in
  `/var/lib/ribosome/home/mirror-login.url`, readable by the service user (and root) only.
* **Sources owned by other accounts.** The service user needs read access (group membership or
  an ACL) and, for a git repository, the administrator's explicit trust:
  `sudo -u ribosome git config --global --add safe.directory <path>`. Do this only for
  repositories whose configuration the ribosome's user may trust; the git sensor turns off the
  commands such configuration can name (SEE-13), but trust remains a decision.
* **Managed directories** should hold files owned by the ribosome's user: compressed and restored
  files belong to it, with the original permission bits.
* **Halts.** Without the hive a ribosome learns of a halt when it syncs: before every cycle and
  before every approval. Enable the hive between hosts for halts within seconds (QR-02).
* **Journals** written before TR-V1 was fixed still hold the sign-in links of processes that
  have since stopped; those links no longer work.

## 7 Conclusion

The product installs and runs as two hardened systemd services on a Linux host shared with other
workloads, without touching them. The first installation found eight defects that neither the
Windows host nor the containers could show, three of them in security controls (TR-V1, TR-V2,
TR-V3). All eight are fixed and covered by regression tests, and a fresh installation with the
fixed code passed every check. Running across several hosts (the governance plane on its own
host behind TLS, the hive between hosts, a compute ribosome on the model server) is pilot phase 3.
