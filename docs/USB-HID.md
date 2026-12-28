# USB and HID Incident Classification

## Purpose

Define the declarative, **propose-only** classification contract for USB and
HID input-loss incidents reported to HostGuard (`wellmanifest.hostguard/ticket/v1`),
distinguishing recoverable port autosuspend failures from full xHCI controller
outages. This pack ships no USB probe, power writer, driver unbinder, or
controller resetter. Runtime diagnostics live in
[`semcod/fixusb`](https://github.com/semcod/fixusb) and policy consumption in
`subactor/hostguard`.

## Rules

| Id | Signal / Rule | MUST |
| --- | --- | --- |
| `USB-001` | `USB_SUSPEND_FAILED` | Classify repeated kernel suspend errors (`errno` such as `-71` / `-110`) on an individual port or hub separately from controller loss. Default action: `warn`, `killProposed: false`. |
| `USB-002` | `USB_REPEATED_DISCONNECT` | Record repeated disconnect/re-enumeration counts per port (`usb:<port>`) without blaming a sibling device or implying root cause from timing alone. Default action: `warn`, `killProposed: false`. |
| `USB-003` | `XHCI_DEAD` | Classify xHCI host-controller failure (`usb:<pci-bdf>`) separately from port autosuspend. Include `disconnects_within_2s` as a host-wide correlation count (never causation attribution). Severity: `ERROR`, default action: `escalate`, `killProposed: false`. A controller fault **blocks all automated writes**, including hub `power/control` changes. |
| `USB-004` | Missing measurement is never zero | When journal access, sysfs, or previous-boot logs are unavailable or unreadable, emit an explicit unavailable/error status (`exit 2` in `fixusb` CLI) — never report `disconnects: 0` or "healthy". |
| `USB-005` | No serials or raw logs in shared events | Public reports and UriBus summaries MUST redact device serial numbers and omit raw kernel log lines; identify devices only by bus/port path or host-local instance fingerprint. |
| `USB-006` | Bounded opt-in mitigation | Any change to a single qualified hub's `power/control` (`auto` → `on`) requires explicit operator authorization, matching boot and instance fingerprint, and absence of any `XHCI_DEAD` fault. Setting read-back proves only the sysfs value, not physical keyboard/mouse recovery; input recovery MUST be verified independently. Controller resets, driver unbinds, firmware flashes, and synthetic input injection remain out of scope and forbidden automatically. |

## Outputs

Structured incidents emit `wellmanifest.hostguard/ticket/v1` records with:

- `classification`: `"usb_fault"`
- `kind`: `"host.threat"`
- `signal`: `"USB_SUSPEND_FAILED"` | `"USB_REPEATED_DISCONNECT"` | `"XHCI_DEAD"`
- `severity`: `"WARNING"` (`USB_SUSPEND_FAILED`, `USB_REPEATED_DISCONNECT`) | `"ERROR"` (`XHCI_DEAD`)
- `proposedAction`: `"warn"` | `"escalate"`
- `killProposed`: `false` (always)
- `subjectRef`: `"usb:<port-or-pci-bdf>"` (redacted; no serial number)

## Errors

- If journal or sysfs evidence cannot be read, treat observation as incomplete
  and escalate without mutating power state (`USB-004`).
- If `XHCI_DEAD` is present for the boot, refuse all hub power changes and
  arrange controlled operator recovery via an independent input path.

## Regression Anchor

Named reference incident (`2026-12-28`, kernel `6.17.0-41-generic`, previous
boot `-b -1` observed read-only with `semcod/fixusb` `cff38df7`):

| Signal | Target (redacted) | Count / Detail | Severity / Action |
| --- | --- | --- | --- |
| `USB_SUSPEND_FAILED` | `usb:4-5.2` | `58`, `errno -71` | `WARNING` / `warn` |
| `USB_SUSPEND_FAILED` | `usb:3-3.2.4` | `1`, `errno -110` | `WARNING` / `warn` |
| `USB_REPEATED_DISCONNECT` | `usb:4-5`, `usb:4-5.2` | `108` each | `WARNING` / `warn` |
| `XHCI_DEAD` | `usb:0000:00:14.0` | `1`, `disconnects_within_2s: 15` | `ERROR` / `escalate` (blocks writes) |

Total host disconnects observed in previous boot: `241` (`current` boot after
reboot: `0`).

## Where code lives

- `semcod/fixusb` — read-only journal/sysfs diagnostic, offline replay, and
  explicit opt-in single-hub `power/control` mitigation with restore.
- `subactor/hostguard` — periodic consumer of `wellmanifest.hostguard/ticket/v1`
  records alongside memory, swap, PSI, and storage signals.
- This document is standard only; it adds no executable runtime.
