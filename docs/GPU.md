# GPU

## Purpose

Name the GPU values that a hostguard **product** may observe, with their units,
missing values, freshness and source. This pack does **not** read a GPU. The
vocabulary maps the draft report of
[`semcod/fixgpu`](https://github.com/semcod/fixgpu) 0.3.0
(`fixgpu.snapshot/v1-draft`). It is not part of `hostguard-policy.schema.json`
and adds no threshold and no kind.

## Syntax

```text
GPU
  OBSERVED_AT utc-time
  SOURCE nvidia-smi | linux-drm
  DEVICE pci-address | source/local-id
  MEMORY_TOTAL_BYTES n | null
  MEMORY_USED_BYTES n | null
  BUSY_PERCENT n | null
  TEMPERATURE_CELSIUS n | null
  POWER_WATTS n | null
```

## Inputs

One entry per device and source, taken from a report that already exists.

| Term | fixgpu field | Unit and meaning |
| --- | --- | --- |
| `observedAt` | `observed_utc` | UTC time after the device rows were read |
| `source` | `devices[].source` | Tool that supplied the row |
| `sourceStatus` | `source_status.nvidia`, `source_status.drm` | Whether each source could be read |
| `localId` | `devices[].local_id` | Name inside one source; can change after a restart |
| `pciAddress` | `devices[].pci_address` | Identity of the card on one host |
| `mayOverlap` | `device_rows_may_overlap` | Always true: one card can have a row per source |
| `memoryTotalBytes` | `devices[].vram_total_bytes` | Bytes the driver reports as GPU memory |
| `memoryUsedBytes` | `devices[].vram_used_bytes` | Bytes in use, from the same row as the total |
| `busyPercent` | `devices[].busy_percent` | Percent of the driver's own sampling period |
| `temperatureCelsius` | `devices[].temperature_c` | Degrees Celsius |
| `powerWatts` | `devices[].power_w` | Watts of the card, not of the host |

Out of scope, because they are not GPU measurements or belong elsewhere:

| fixgpu field | Reason |
| --- | --- |
| `schema`, `status` | Describe the report, not the GPU |
| `devices[].model`, `devices[].driver` | Inventory |
| `devices[].vendor`, `devices[].device` | Inventory |
| `backend_tools` | A tool on `PATH` does not show that it works |
| `render_access` (`status`, `visible`, `read_write_permitted`) | Permissions of the user who ran the report |
| `cpu_psi_some_avg10` | CPU pressure; belongs to the host CPU |
| `authority`, `production_gate` | The report's own limits; they grant nothing here |

## Outputs

- **Missing**: `null` means unknown. It is never zero and never a finding.
  Used memory above the total is unknown too.
- **Freshness**: a product declares its own maximum age. Compare it with
  `observedAt`. An older value, or one with a time in the future, is unknown.
- **One card, several rows**: join rows by `pciAddress` and take each value
  from one source. `nvidia-smi` writes the PCI domain with eight digits and
  sysfs with four; compare them as numbers. Never add the rows together.
- **Shared memory**: an integrated GPU can use host RAM. The report does not
  tell shared from dedicated memory, so do not add GPU memory to RAM or swap.
- **Effect**: observe only. A high value is a signal, not a cause. It must not
  unload a model, stop a process or change a driver. `host.powerWatts` stays
  the RAPL package value; see [RAPL.md](RAPL.md).

## Errors

This pack has no GPU diagnostic code. An unreadable source is a
`sourceStatus`, not a finding. Read errors belong to the product and stay
observe-only.

## Examples

A card seen by both sources, with 4 of 8 GiB used:

| Term | `nvidia-smi` row | `linux-drm` row | Result |
| --- | --- | --- | --- |
| `pciAddress` | `00000000:01:00.0` | `0000:01:00.0` | one card |
| `memoryTotalBytes` | 8589934592 | `null` | 8589934592 |
| `memoryUsedBytes` | 4294967296 | `null` | 4294967296 |
| `busyPercent` | 20 | `null` | 20 |
| `powerWatts` | `null` | `null` | unknown |
