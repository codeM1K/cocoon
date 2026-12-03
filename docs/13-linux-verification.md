# RIB-TR-014 — Linux Verification Report

| Field | Value |
| --- | --- |
| Document ID | RIB-TR-014 |
| Structured after | ISO/IEC/IEEE 29119-3:2021 (test completion report) |
| Baseline | Product 0.1.0 |
| Date | 2026-12-02 |
| Product name | Recorded when the product was called **Cocoon**; it was renamed **Ribosome** on 2026-12-03. The text uses the new name; the commands, paths and identifiers of the runs, and the evidence files, used the old one (`cocoon`, `COCOON/1`, `c-` identifiers) |
| Evidence | [evidence/linux-verification-2026-12-02.json](evidence/linux-verification-2026-12-02.json); `tools/posix_checks.py`; `tools/linux-test.Containerfile` |

## 1 Scope and objective

Until this report the product had run only on Windows, so its POSIX code paths were listed as
not verified (RIB-VVP-010 §10): the `RLIMIT_AS` memory limit and lowered priority (HOST-1),
service discovery through systemd (system sensor), descriptor-relative file operations that
confine an action to its managed directory (T17; ACT-4, ACT-9) and owner-only key files (PRV-1).
This report records the whole test suite and those paths on Linux.

## 2 Test environment

| Item | Value |
| --- | --- |
| Host | Podman 6.1 machine on the development PC (Windows 11, WSL2 kernel 6.18) |
| Environment A | `tools/linux-test.Containerfile`: Fedora 44, systemd running as PID 1 with real units (sshd, crond, journald and others), CPython 3.14.10 |
| Environment B | `python:3.11-slim` (Debian, no systemd), CPython 3.11.18, the oldest supported version |
| User | Non-root (uid 1000) in both, so that permission checks are not bypassed |
| Code | The working tree as committed with this report |
| Warnings | Treated as errors (`filterwarnings = ["error"]`, added by TR-L3) |

A container shares the host kernel, so this verifies the code on Linux, not on a particular
distribution's installation as a service. Installation as a systemd service on a dedicated Linux
host is part of the pilot.

## 3 Procedure

1. The full test suite (`pytest`) in both environments.
2. `tools/posix_checks.py` in both: an allocation of 400 MB under a 256 MB limit; a file swapped
   for a link between inspection and opening; the managed directory renamed and replaced by a
   link to `/etc` while an action holds it open; a managed directory that is itself a link; the
   system sensor's probe on a host with systemd; a key file's mode, and a key file made readable
   by group and others.
3. The same checks on Windows where they apply (junctions instead of links; any user may create
   them).

## 4 Results

| Check | Before the fixes in section 5 | After |
| --- | --- | --- |
| Test suite, environment A | 134 passed, 1 skipped (Archi not installed); with warnings as errors (TR-L1 and TR-L2 fixed): 19 failed, 10 errors | 138 passed, 1 skipped, no warnings |
| Test suite, environment B | First run, with TR-L1 fixed: 137 passed, 1 skipped, 1 warning (TR-L2) | 138 passed, 1 skipped, no warnings |
| Test suite, Windows (CPython 3.14) | 134 passed, 1 skipped (symbolic links need a privilege) | 138 passed, 1 skipped, no warnings |
| HOST-1 memory limit | Applied; 400 MB allocation refused; nice 10 | Unchanged |
| Descriptor-relative operations | **Off** (TR-L1) | On |
| File swapped for a link before opening | Refused (`O_NOFOLLOW`) | Unchanged |
| Managed directory swapped for a link while open | **Followed into `/etc`** (TR-L1) | Operations stay on the opened directory (Linux); the directory cannot be renamed or deleted while held (Windows) |
| Managed directory that is a link or junction | **Accepted** on Linux and Windows (TR-L1); on Windows `logs.compress_old` compressed a file in the junction's target | Refused |
| System sensor with systemd | 7 running services listed; listener and node found | Unchanged |
| System sensor without systemd | No services, no error | Unchanged |
| Key files (PRV-1) | Mode 0600; group-readable key refused | Unchanged |

## 5 Findings

| Ref | Finding | Disposition |
| --- | --- | --- |
| TR-L1 | Descriptor-relative file operations were never used on Linux. Their switch tested `os.replace in os.supports_dir_fd`, which is false on every platform: Python lists `os.rename`, which uses the same system call. The fallback compared resolved paths, so a local user who could replace a managed directory with a link (write access to its parent) could make `logs.compress_old` and its undo act on another directory, such as `/etc`, with the ribosome's privileges. The same held on Windows with a junction, which needs no privilege. | Fixed: the switch tests `os.rename` and the other capabilities used. A managed directory that is a link or junction is refused on every platform. On Linux operations are relative to a descriptor opened with `O_NOFOLLOW` and checked against the inspected directory; on Windows the directory is held open without delete sharing, so neither it nor any directory above it can be renamed or deleted during the action. Three regression tests (`test_review_regressions.py`) run on Windows (with junctions) and Linux. T17 updated in RIB-SEC-007. |
| TR-L2 | Stopping a hive node did not wait for connections being handled. On Python 3.11 the handler outlived `stop()` and was destroyed later with the stopped loop, abandoning a message in progress; on 3.12 and later `stop()` failed with a timeout after 5 s whenever a peer held a connection open without sending, and in the demo a failure there left the remaining nodes running. | Fixed: `stop()` gives handlers and relays in flight 2 s, then cancels them, on every version. Regression test `test_stop_leaves_no_handler_or_relay_in_flight`. |
| TR-L3 | Resources left to the garbage collector: the hive node's event loop was never closed; the governance client did not close error responses (each refused request held a connection); `ribosome status` did not close the store; and the tests left servers, responses and databases open. | Fixed, and warnings are now errors in the test configuration so that a new leak fails the build. |

## 6 Conclusion

The POSIX code paths work on Linux after the fixes above, with Python 3.11 and 3.14, as a
non-root user. TR-L1 was a real defect in a security control that only a run on Linux could
show: the Windows tests passed because Windows uses the other code path. Installation and
operation as a service on a dedicated Linux host followed in RIB-TR-015.
