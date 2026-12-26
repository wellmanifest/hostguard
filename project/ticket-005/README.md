# Ticket 005: Adopt native governance v0.20.185

- **ID**: ticket-005
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Migrate `wellmanifest/hostguard` from the minimal legacy Wellman baseline scaffold (`profile:baseline` `0.24.0`) to published `wellmanifest/new-project` `v0.20.185` (`33d67ac97fd9bd9c8bf6a9a0acaebf119d30e818`), installing `./project/new-ticket.sh`, `./project/governance-check.sh`, `.governance/manifest.lock.json`, `.github/workflows/new-project-governance.yml`, `.github/workflows/new-project-branch-hygiene.yml`, and `project/TICKETS.md`.

## Acceptance criteria

- [x] AC-01: `create_adoption_lock.py --check` reports `up-to-date wellmanifest/new-project 0.20.185 at 33d67ac97fd9bd9c8bf6a9a0acaebf119d30e818`.
- [x] AC-02: Canonical `ticket-005` worktree allocated via `./project/new-ticket.sh` with a real controller lease.
- [x] AC-03: `./project/governance-check.sh` passes cleanly (`GOV-PASS`).
- [x] AC-04: Lockfile, allocator, gate, and CI workflows are installed.
