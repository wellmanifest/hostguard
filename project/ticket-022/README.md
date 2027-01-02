# Ticket 022: Refresh the DSL manifest after the journal retention contract

- **ID**: ticket-022
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2027-01-02

## Goal and scope

Pull requests #25 and #26 changed the policy schema and src/hostguard.py outside the scope of dsl-manifest.json. The manifest still holds the previous digests. Record the digests of the merged files.

## Acceptance criteria

- [x] AC-01: Every artifact digest in dsl-manifest.json equals the SHA-256 of its file
- [x] AC-02: No other field of the manifest changes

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
