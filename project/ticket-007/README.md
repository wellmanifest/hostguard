# Ticket 007: Fix dsl-manifest.json decisionProtocol and digests

- **ID**: ticket-007
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Add `llm.decisionProtocol: "none"` and refresh the 6 stale SHA-256 artifact digests in `dsl-manifest.json` (`schemas/hostguard-policy.schema.json`, `questions/interview.json`, `src/hostguard.py`, `docs/HOSTGUARD.md`, `examples/linux-host.hostguard.json`, `examples/linux-host.hostguard.dsl`), resolving all 8 `dsl_check.py` errors.

## Acceptance criteria

- [x] AC-01: `dsl_check.py validate --root . dsl-manifest.json` reports `DSL-PASS (0 errors)`.
- [x] AC-02: `./project/governance-check.sh` reports `GOV-PASS (0 errors, 0 warnings)`.
