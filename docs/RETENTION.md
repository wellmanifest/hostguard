# RETENTION

## Purpose

A propose-only rule set for hosts whose disk fills from state that is neither a
package cache nor a threat: AI IDE sessions, agent staging directories, run
archives, package stores and workspace data. The pack still ships no probe or
deleter; it defines what a cleanup product must report and what it must never
remove without an owner choice.

## Incident that motivated it

A 1.9 TB root filesystem reached 99% used (21 GB free). `fixos cleanup --list`
found 53 GB of service data but missed:

- `~/.codex` 36 GB, `~/.qoder` 21 GB and `~/.config/Cursor` 32 GB because the
  scanner measured only a few cache subdirectories, not the state roots;
- 14 GB of stale Heyasa pre-window volume staging and 4.8 GB of old
  ecosystem-run artifacts outside the `YYYY/MM/DD` retention layout;
- the Docker image layer footprint because `docker system df` exceeded a 5 s
  probe timeout and the scan reported the size as unknown.

Safe cache and stale-run cleanup recovered about 30 GB. The remaining gap to a
15% floor required an explicit owner decision about AI IDE caches, workspace
data, models and storage expansion.

## Rules

| Id | MUST | Proof |
| --- | --- | --- |
| `RET-001` top consumers | Every cleanup report names the largest state roots with total, safe-cache and user-data bytes; a root is never hidden because only a cache child was measured. | Fixture home with a large user-data child and a small cache child is reported with both sizes. |
| `RET-002` owner data | User data (sessions, workspaces, history, shared clients, installed extensions, model files) is never deleted by a bulk action; only explicit safe-cache paths may be cleaned. | Test: a review-only root yields no cleanup command and no auto-selection. |
| `RET-003` vendor probe budget | External size probes (`docker system df`, container runtimes, package managers) have a configurable timeout with a visible, non-zero default; a timeout is reported as incomplete, never as `0`. | Inject a timeout; report contains the configured seconds and an incomplete-measurement marker. |
| `RET-004` cleanup receipt | A cleanup records the exact paths, before/after free bytes, tool version and retained paths outside the checkout. | Receipt validates and cites the target filesystem. |
| `RET-005` floor honesty | A 15% free-space target is a goal, not a licence to delete user data. If safe cleanup cannot reach it, the report states the remaining gap and the owner decision required. | Report with a 230 GB gap names the candidate classes and does not claim success. |

## Adoption

- `semcod/fixos` is the reference implementation: read-only AI IDE state
  classification, stale state store reporting and a review-only service entry.
- A hostguard policy that opts into retention adds `SIGNAL retention` and the
  `retention_debt` classification. The effect model stays observe → warn →
  ticket → notify_founder; no kill or block capability is involved.

## Out of scope

No deletion, no probe loop, no Docker volume policy, no model management and no
authorization to remove user data. Those belong to the concrete cleanup product
and the repository owner.
