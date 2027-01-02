# Ticket 020: Add autonomy journal retention >= 72h policy schema and RESILIENCE rule (PLF-44917)

- **ID**: ticket-020
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2027-01-02

## Goal and scope

Part 1 of 2 for `wellmanifest/hostguard#4` (`PLF-41671`, tracked by `PLF-44917` / `wellmanifest/hostguard#23`): define the normative autonomy journal retention (`journalRetentionHours >= 72`), storage-cap, and rate-limiting policy contract (`RES-015`) in `docs/RESILIENCE.md` and `schemas/hostguard-policy.schema.json`, plus valid and invalid example fixtures under `examples/`. No changes to `src/`, `tests/`, existing examples, or `dsl-manifest.json`; Part 2 (`PLF-44918`) implements validator enforcement and unit tests.

## Acceptance criteria

- [x] AC-01: `schemas/hostguard-policy.schema.json` adds optional top-level `journal` (`$defs/journal`) enforcing `journalRetentionHours >= 72`, `maxSizeBytes`, `rateLimitIntervalSec`, `rateLimitBurst`, optional `maxFileBytes`, and optional `autonomyUnits`, while keeping existing policies valid.
- [x] AC-02: `docs/RESILIENCE.md` documents `RES-015` (autonomy journal retention `>= 72 h` and chatty-unit noise control) with the normative schema field names and regression guard.
- [x] AC-03: Valid fixture `examples/autonomy-journal.hostguard.json` passes Draft 2020-12 JSON Schema validation and `hostguard.validate_policy`, and invalid fixture `examples/invalid/journal-retention-below-72h.hostguard.json` fails schema validation on `journal.journalRetentionHours`.
- [x] AC-04: All 25 existing unit tests pass untouched; `./project/governance-check.sh` and `wellman check` report 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 68/100 |
| Complexity | L |
| Estimated effort | 73 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
