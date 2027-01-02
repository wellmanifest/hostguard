# Ticket 021: Validate autonomy journal retention >= 72h policy and add regression tests (PLF-44918)

- **ID**: ticket-021
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2027-01-02

## Goal and scope

Part 2 of 2 for `wellmanifest/hostguard#4` (`PLF-41671`, tracked by `PLF-44918` / `wellmanifest/hostguard#24`, following merged Part 1 `#25` / `PLF-44917`): enforce the optional top-level `journal` contract (`RES-015`) in `src/hostguard.py` (`validate_journal` called from `validate_policy`) and add regression tests in `tests/test_hostguard.py`. No changes to `schemas/`, `docs/`, `examples/`, or `dsl-manifest.json`.

## Acceptance criteria

- [x] AC-01: `validate_journal` validates required strict integer bounds (`journalRetentionHours >= 72`, `maxSizeBytes >= 1048576`, `rateLimitIntervalSec >= 1`, `rateLimitBurst >= 1`), optional `maxFileBytes` (`>= 65536` and `<= maxSizeBytes`), optional `autonomyUnits` (non-empty list of unique strings, `1..160` chars), non-object `journal` (`HG-RES-001`), and unknown keys (`HG-KIND-001`).
- [x] AC-02: Existing policies without `journal` remain valid, and `examples/autonomy-journal.hostguard.json` passes both `validate_policy` and CLI `validate`.
- [x] AC-03: `examples/invalid/journal-retention-below-72h.hostguard.json` and regression subtests for below-floor, boolean, missing, overflowing, unknown, non-object, and invalid `autonomyUnits` inputs fail closed with expected finding codes and JSON paths.
- [x] AC-04: Full `unittest` suite, `./project/governance-check.sh`, and `wellman check` report 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
