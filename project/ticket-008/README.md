# Ticket 008: Add errors/README.md catalog indexing hostguard error runbooks

- **ID**: ticket-008
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Add `errors/README.md` indexing all 15 `docs/ERROR/` runbooks and 2 `docs/CRITICAL/` runbooks to satisfy `wellmanifest/logs` (`GOV-LOGS-MISSING`).

## Acceptance criteria

- [x] AC-01: `errors/README.md` links every existing `docs/ERROR/*.md` and `docs/CRITICAL/*.md` runbook and clears `GOV-LOGS-MISSING`.
- [x] AC-02: `./project/governance-check.sh --base origin/main --no-cache` exits 0.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
