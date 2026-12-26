# Ticket 010: Pin the DSL manifest to a published revision

- **ID**: ticket-010
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Scope task `wellmanifest/hostguard/manifest-migration-01`. The manifest locks `wellmanifest/dsl@b7d0595c`, whose schema does not know the field `llm.decisionProtocol`
that the manifest carries, so it fails its own pin. Lock `c9b44856`, the current revision, which requires the field.

## Acceptance criteria

- [x] AC-01: The manifest has no errors against the schema revision it names, and `dsl_check.py validate` from that revision passes.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 40/100 |
| Complexity | M |
| Estimated effort | 40 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
