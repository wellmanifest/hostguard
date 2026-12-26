# HostGuard Error Catalog

Consumer-facing index of `wellmanifest/hostguard` error and critical finding codes, linking to the normative runbooks under [`docs/ERROR/`](../docs/ERROR/) and [`docs/CRITICAL/`](../docs/CRITICAL/).

## Error Codes (`docs/ERROR/`)

| Code | Meaning | Runbook |
|---|---|---|
| `HG-BLOCK-001` | Block is granted without `capability://hostguard/block/v1` or uses a foreign grant | [`docs/ERROR/HG-BLOCK-001.md`](../docs/ERROR/HG-BLOCK-001.md) |
| `HG-CLASSIFY-001` | Policy is missing `inventory_vs_runtime`, `classify_before_threat`, or required classification guards | [`docs/ERROR/HG-CLASSIFY-001.md`](../docs/ERROR/HG-CLASSIFY-001.md) |
| `HG-DOCKER-001` | `probe.dockerSock` is not `none` or `read-only`, or Docker safety rule is missing | [`docs/ERROR/HG-DOCKER-001.md`](../docs/ERROR/HG-DOCKER-001.md) |
| `HG-GRANT-001` | Kill is granted without `capability://hostguard/kill/v1` or uses a foreign grant | [`docs/ERROR/HG-GRANT-001.md`](../docs/ERROR/HG-GRANT-001.md) |
| `HG-INTERVAL-001` | `probe.intervalSeconds` is missing or below 5 | [`docs/ERROR/HG-INTERVAL-001.md`](../docs/ERROR/HG-INTERVAL-001.md) |
| `HG-INUSE-001` | In-use tools treated as threats or missing `treat_in_use_tool_as_threat` forbid | [`docs/ERROR/HG-INUSE-001.md`](../docs/ERROR/HG-INUSE-001.md) |
| `HG-KIND-001` | Document uses an unknown schema, kind, signal, action, or packaging value | [`docs/ERROR/HG-KIND-001.md`](../docs/ERROR/HG-KIND-001.md) |
| `HG-NOISE-001` | `probe_noise` is missing the `treat_probe_noise_as_debt` forbid | [`docs/ERROR/HG-NOISE-001.md`](../docs/ERROR/HG-NOISE-001.md) |
| `HG-NOTIFY-001` | Notify audience is not `founder`, or channels are empty/unknown | [`docs/ERROR/HG-NOTIFY-001.md`](../docs/ERROR/HG-NOTIFY-001.md) |
| `HG-PID1-001` | `kill.never` is missing `pid:1`, `guardian_self`, or `allowlisted_instance` | [`docs/ERROR/HG-PID1-001.md`](../docs/ERROR/HG-PID1-001.md) |
| `HG-POA-001` | A `capability_surface` classification is missing `require_kill_grant` | [`docs/ERROR/HG-POA-001.md`](../docs/ERROR/HG-POA-001.md) |
| `HG-RES-001` | Product claims hostguard conformance without passing resilience proof | [`docs/ERROR/HG-RES-001.md`](../docs/ERROR/HG-RES-001.md) |
| `HG-SCOPE-001` | `probe.scopes` or classification `scope` uses an invalid value | [`docs/ERROR/HG-SCOPE-001.md`](../docs/ERROR/HG-SCOPE-001.md) |
| `HG-SERVE-001` | `probe.source` is `editor-view`, or `served_artifact` allows unsafe actions | [`docs/ERROR/HG-SERVE-001.md`](../docs/ERROR/HG-SERVE-001.md) |
| `HG-UNKNOWN-001` | `policy.unknownPolicy` is not `reject` | [`docs/ERROR/HG-UNKNOWN-001.md`](../docs/ERROR/HG-UNKNOWN-001.md) |

## Critical Findings (`docs/CRITICAL/`)

| Code | Risk | Runbook |
|---|---|---|
| `HG-BLOCK-001` | Block action (process stop, container kill/stop, drop-cap) runs without grant | [`docs/CRITICAL/HG-BLOCK-001.md`](../docs/CRITICAL/HG-BLOCK-001.md) |
| `HG-KILL-001` | Kill runs without `capability://hostguard/kill/v1` or targets PID 1 / guardian | [`docs/CRITICAL/HG-KILL-001.md`](../docs/CRITICAL/HG-KILL-001.md) |

## See Also

- Documentation index: [`docs/README.md`](../docs/README.md)
- HostGuard overview: [`README.md`](../README.md)
