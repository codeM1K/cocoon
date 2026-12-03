# RIB-TR-018 — First Graduation Report (pilot phase 4)

| Field | Value |
| --- | --- |
| Document ID | RIB-TR-018 |
| Structured after | ISO/IEC/IEEE 29119-3:2021 (test status report while the pilot runs; test completion report when it ends) |
| Baseline | Product 0.1.0 |
| Date | 2026-12-03 (started) |
| Status | **In progress.** Started 2026-12-03; `logs.compress_old` at rung 2, collecting the principal's decisions |

## 1 Scope and objective

Pilot phase 4 (concept §8, item 4) is the first graduation: one reversible action class,
`logs.compress_old`, earns rung 4 on a real host, on evidence that the governance plane checks,
and a failed action then demotes it. The validation criterion is RIB-VVP-010 §8: *one class
promoted to rung 4 on evidence; a failed action demotes it*.

The system test `test_phase4_first_graduation_earned_in_the_loop` already runs this loop on a
simulated clock. This report records it on the VM of RIB-TR-015 and RIB-TR-016, in real time,
with the principal's own decisions.

## 2 Set-up

| Item | Value |
| --- | --- |
| Host | The VM of RIB-TR-015 and RIB-TR-016. The governance plane and the server ribosome run there as hardened services |
| Action class | `logs.compress_old`: gzip plain files older than 14 days in a managed directory. Reversible, with a 7-day undo window. Envelope: the directory lies inside the managed directories, and 7 ≤ `older_than_days` ≤ 365 |
| Managed directory | One directory owned by the ribosome's service user. It starts with 12 old log files (3.2 MB) carried over from RIB-TR-015 |
| Log source | A timer writes one day's synthetic application log (about 1.4 MB of request lines with status and duration) into the managed directory each day. From day 14 on, one file crosses the action's 14-day threshold every day. The log is synthetic; the proposals, decisions, approvals, actions, undo and ledger are real |
| Principal | The project owner, who decides in the Mirror through an SSH tunnel to its loopback port |
| Genome | v2, published 2026-12-03 with signatures from two Genome keys. The v1 body is unchanged except for version and validity: v1 would have lapsed on 2027-01-02, inside the pilot, so v2 is valid until 2027-02-01. Promotion parameters: 30-day window, `n_min` 10, at least 70 % accepted, Brier score at most 25 %, no incidents. Noise budget: 3 proposals a week |
| Starting point | `logs.compress_old` at rung 2 (proposals); stage EMERGED; ledger evidence n = 0. `propose.automation` stays at rung 1, so that only this class uses the weekly noise budget |

## 3 Procedure and expected timeline

| Step | What happens | Earliest |
| --- | --- | --- |
| Rung 2 → 3 | The ribosome proposes compressing the old files at most once a day and three times a week (noise budget, MEA-3). The principal accepts or rejects each proposal; at rung 2 an accepted proposal is only recorded, and nothing is compressed. Ten decisions, at least 70 % of them accepted, make the class eligible. The principal then signs the promotion in the Mirror, and the ledger checks the evidence before granting it (GOV-4, TRU-2) | 10th proposal on 2026-12-24 |
| Rung 3 → 4 | Each day the ribosome asks to compress the file that crossed 14 days. The principal approves with a signature; the action runs in the service's sandbox and is audited. Ten approved actions make the class eligible for rung 4 | about 2027-01-03 |
| Rung 4 | The ribosome compresses on its own, inside the envelope, and notifies the principal (ACT-5) | the next day |
| Demotion | The principal undoes one autonomous action and flags it as an incident. The effective rung drops to 3 at once (TRU-1), and the ledger records rung 3 at the next sync | the same day |

The criterion is met when the ledger records rung 4 for the class on its evidence, then rung 3
after the incident, and the audit chain is intact.

## 4 Progress

| Date (UTC) | Event |
| --- | --- |
| 2026-12-03 14:19 | First proposal: compress the 12 old files, about 3 MB |
| 2026-12-03 18:39 | Genome v2 accepted by the ribosome. Log source started; first file 1.4 MB. Mirror reached through the tunnel: sign-in link accepted, proposal shown with Accept and Reject, refused without the session cookie |

## 5 Observations

| ID | Observation |
| --- | --- |
| TR-G1 | The default Genome makes the first graduation take at least about a month, and the noise budget, not the daily rule, sets the pace at rung 2. Three proposals a week give at most 12 or 13 in the 30-day window, against 10 needed. Rung 3 needs no budget, so its ten approvals take ten days. Proposals stay open until decided, so a missed week can be caught up as long as the decisions fall within 30 days of each other. This is by design (MEA-3 keeps the principal from being flooded); it is recorded so that the duration is expected |

## 6 Pilot footprint on the VM

Added for this phase, and removed when it ends:
- the log source `/opt/ribosome/pilot_applog.py`, run by `ribosome-pilot-applog.timer` as the
  ribosome's service user, with writes confined to the managed directory;
- `ribosome-pilot-status`, a read-only summary for the principal: rung, evidence toward the next
  rung, open proposals and approvals, the managed directory and the Genome's validity.
