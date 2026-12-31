# HostGuard Documentation Index

Index of `wellmanifest/hostguard` specifications, guides, and error catalogs.

## Core Documentation

- [HOSTGUARD.md](HOSTGUARD.md) — hostguard standard specification
- [CLASSIFY.md](CLASSIFY.md) — inventory vs runtime classification rules
- [INTERVIEW.md](INTERVIEW.md) — hostguard interview questionnaire
- [MAPPING.md](MAPPING.md) — signal and classification mapping
- [SUGGEST.md](SUGGEST.md) — remediation suggestion rules
- [VALIDATE.md](VALIDATE.md) — policy validation rules
- [RESILIENCE.md](RESILIENCE.md) — resilience proof requirements
- [RETENTION.md](RETENTION.md) — data retention rules
- [DOCKER.md](DOCKER.md) — Docker socket safety rules
- [NOTIFY.md](NOTIFY.md) — founder notification rules
- [RAPL.md](RAPL.md) — RAPL power probe guidance
- [GPU.md](GPU.md) — GPU observation vocabulary: units, missing values, freshness and source
- [USB-HID.md](USB-HID.md) — USB/HID incident classification contract (propose-only)
- [Atlas r6.32 R01/R02 Readback](analysis/atlas-r632-r01-r02-readback.md) — independent URTLog #354 (`14/14` slots) and HostGuard G01 telemetry readback ([JSON](analysis/atlas-r632-r01-r02-readback.json))

## Error and Critical Finding Catalogs

- Consumer index: [`errors/README.md`](../errors/README.md)
- Error runbooks:
  - [`ERROR/HG-BLOCK-001.md`](ERROR/HG-BLOCK-001.md)
  - [`ERROR/HG-CLASSIFY-001.md`](ERROR/HG-CLASSIFY-001.md)
  - [`ERROR/HG-DOCKER-001.md`](ERROR/HG-DOCKER-001.md)
  - [`ERROR/HG-GRANT-001.md`](ERROR/HG-GRANT-001.md)
  - [`ERROR/HG-INTERVAL-001.md`](ERROR/HG-INTERVAL-001.md)
  - [`ERROR/HG-INUSE-001.md`](ERROR/HG-INUSE-001.md)
  - [`ERROR/HG-KIND-001.md`](ERROR/HG-KIND-001.md)
  - [`ERROR/HG-NOISE-001.md`](ERROR/HG-NOISE-001.md)
  - [`ERROR/HG-NOTIFY-001.md`](ERROR/HG-NOTIFY-001.md)
  - [`ERROR/HG-PID1-001.md`](ERROR/HG-PID1-001.md)
  - [`ERROR/HG-POA-001.md`](ERROR/HG-POA-001.md)
  - [`ERROR/HG-RES-001.md`](ERROR/HG-RES-001.md)
  - [`ERROR/HG-SCOPE-001.md`](ERROR/HG-SCOPE-001.md)
  - [`ERROR/HG-SERVE-001.md`](ERROR/HG-SERVE-001.md)
  - [`ERROR/HG-UNKNOWN-001.md`](ERROR/HG-UNKNOWN-001.md)
- Critical runbooks:
  - [`CRITICAL/HG-BLOCK-001.md`](CRITICAL/HG-BLOCK-001.md)
  - [`CRITICAL/HG-KILL-001.md`](CRITICAL/HG-KILL-001.md)
