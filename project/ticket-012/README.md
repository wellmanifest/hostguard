# Ticket 012: Document USB/HID incident classification separating autosuspend from xHCI

- **ID**: ticket-012
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-28

## Goal and scope

Add `docs/USB-HID.md` defining the propose-only HostGuard classification
contract for USB/HID input-loss incidents (`wellmanifest.hostguard/ticket/v1`),
separating `USB_SUSPEND_FAILED` (autosuspend) and `USB_REPEATED_DISCONNECT`
from `XHCI_DEAD` (controller outage), aligned with `semcod/fixusb` (`cff38df7`).
No runtime code, schema breaking change, or hardware action is introduced.

## Acceptance criteria

- [x] AC-01: `docs/USB-HID.md` separates `USB_SUSPEND_FAILED` and `USB_REPEATED_DISCONNECT` from `XHCI_DEAD` with `killProposed: false`.
- [x] AC-02: Missing/unreadable telemetry is forbidden from being reported as zero (`USB-004`), serials are redacted (`USB-005`), and `XHCI_DEAD` blocks all writes (`USB-003`/`USB-006`).
- [x] AC-03: References the redacted `2026-12-28` previous-boot `fixusb` incident (`241` disconnects, `XHCI_DEAD` on `0000:00:14.0`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 32/100 |
| Complexity | S |
| Estimated effort | 27 min |
| Planning budget | 30 min |
| Split recommended | no |

Diagnostics: RADAR-ACCEPTANCE-MISSING.
<!-- ticket-radar:end -->
