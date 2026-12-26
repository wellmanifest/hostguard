# Ticket 009: Add docs/README.md index covering hostguard documentation and error catalogs

- **ID**: ticket-009
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Add `docs/README.md` indexing all 11 core `docs/*.md` documents, 15 `docs/ERROR/` runbooks, 2 `docs/CRITICAL/` runbooks, and `errors/README.md` to satisfy `wellmanifest/docs` (`GOV-DOCS-INDEX-MISSING`).

## Acceptance criteria

- [x] AC-01: `docs/README.md` clears `GOV-DOCS-INDEX-MISSING` in `wellman check`.
- [x] AC-02: `./project/governance-check.sh --base origin/main --no-cache` exits 0.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
