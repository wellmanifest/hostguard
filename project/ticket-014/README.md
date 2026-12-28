# Ticket 014: Atlas r6.32 R01 and R02 independent URTLog and HostGuard G01 readback

- **ID**: ticket-014
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-28

## Goal and scope

Publish the read-only Atlas r6.32 R01 + R02 independent readback report (`docs/analysis/atlas-r632-r01-r02-readback.md` and `.json`) verifying `URTLog #354` deployed runtime digest, `/health` vs `/v1/events` latencies, `:234`/`:237` vs `:240`–`:279` (`14/14` slots), and live `HostGuard G01` CPU/RAM/swap/PSI/storage/USB telemetry without mutating host state.

## Acceptance criteria

- [x] AC-01: Deployed `fb61bf8e` digest, `/health` vs `/v1/events` timings, and `14/14` clean slot wall-clock `p50/p95` are recorded with observation-vs-execution boundaries.
- [x] AC-02: Live `15:13 CET` host load/RAM/swap/PSI, `99%` `/` storage pressure (`268/273` `resource_pressure` cycles), `0` USB faults, and `24h/48h` `NOT_RUN` disclosures are recorded.
- [x] AC-03: `wellmanifest/docs` reports zero findings on the new deliverable and `project/governance-check.sh` passes cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 50 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
