# Ticket 006: Own standard paths in integration workstream

- **ID**: ticket-006
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Assign `dsl-manifest.json`, `schemas/**`, `examples/**`, and `questions/**` to `coordination.workstreams.integration.ownedPaths` in `.governance/manifest.json` (clearing all 24 `GOV-WORKSTREAM-005` warnings and unblocking the governed `dsl-manifest.json` fix).

## Acceptance criteria

- [x] AC-01: `.governance/manifest.json` assigns standard paths to `integration` with zero overlap.
- [x] AC-02: `./project/governance-check.sh` reports `GOV-PASS (0 errors, 0 warnings)`.
