---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "atlas-r632-r01-r02-readback",
  "kind": "analysis",
  "version": 1,
  "title": "Atlas r6.32 R01 and R02: independent URTLog #354 slot and HostGuard G01 readback",
  "status": "proposed",
  "owner": "wellmanifest/hostguard",
  "scope": "repository",
  "created": "2026-12-28",
  "updated": "2026-12-28",
  "review_after": "2027-03-28",
  "source_revision": "8a667b099d62cd60a24c7588c5f25ee1a7ca0e5e",
  "affected_repositories": [
    "wellmanifest/hostguard"
  ],
  "evidence": [
    "repo://docs/analysis/atlas-r632-r01-r02-readback.json",
    "repo://docs/USB-HID.md",
    "repo://docs/RESILIENCE.md"
  ]
}
---

# Atlas r6.32 R01 and R02: independent URTLog #354 and HostGuard G01 readback

<!-- docs:section question -->
## Question
Do live system telemetry and primary observer logs independently confirm `URTLog #354` clean slot performance (`R01`) and sustained `HostGuard G01` host relief (`R02`), while separating observation health from execution proof?

<!-- docs:section scope -->
## Scope
Read-only live host and service verification on `2026-12-28` (`15:13 CET`, boot uptime `4h 29m`) covering `uritime-urtlog-api.service` (`127.0.0.1:18799`), `urireactor-atlas-r6182.service` slots `:234`–`:279`, and `subactor-hostguard.service`. No service, swap, disk, or device state was modified.

<!-- docs:section method -->
## Method
1. Verified the active systemd release drop-in (`~current-release.conf`) and timed 10 trials each on `/health` and two `/v1/events?repository=...` endpoints.
2. Parsed all accepted slots in `observer.log` + `invocations.log` (`:234`/`:237` baseline vs `:240`–`:279` post-`fb61bf8e`) for error counts and exact wall-clock `p50`/`p95`.
3. Sampled live loadavg, `/proc/meminfo`, `/proc/pressure/{memory,io}`, `journalctl -k -b` USB/xHCI/DMAR counts, `df -h /`, and `subactor-hostguard.service` boot cycle counts.

<!-- docs:section evidence -->
## Evidence
All raw slot timings, API latency distributions, and host telemetry live in [atlas-r632-r01-r02-readback.json](atlas-r632-r01-r02-readback.json).

<!-- docs:section facts -->
## Facts
- **R01 deployed digest verified**: `uritime-urtlog-api.service` (`PID 2087626`, active since `11:56:01 CET`) runs `releases/fb61bf8e-main/src` (matching `uritime/urtlog` PR #354 `fb61bf8e`).
- **R01 `/health` vs real `/v1/events` queries (10 trials)**: `/health` `p50=2.272 ms / p95=4.898 ms`; `/v1/events?repository=wellmanifest/hostguard&limit=5` `p50=1.977 ms / p95=2.317 ms`; `/v1/events?repository=semcod/apifit&limit=5` `p50=2.274 ms / p95=4.367 ms`.
- **R01 comparable slots (`104` projects / `256` tasks / `564` criteria)**: baseline `:234` had `78 BUDGET_EXHAUSTED` + `22 READ_ERROR`, `:237` took `53.961 s` with `13 READ_ERROR`; post-`fb61bf8e` slots `:240`–`:279` achieved **`14/14` consecutive clean slots** (`0 READ_ERROR`, `0 BUDGET_EXHAUSTED`, wall-clock `p50=14.171 s`, `p95=29.992 s`, `max=36.672 s`). However, `criterion_states.UNKNOWN=564` and `task_actions.HOLD_FOR_READBACK=256` remain unchanged.
- **R02 live host pressure refuted single-point relief**: at `15:13:09 CET`, load climbed back to `35.78 / 41.16 / 40.54` (vs `23.98` at `14:57 CET`), swap rose to `20.36 GiB` (`MemAvailable 34.79 GiB`), `io PSI avg300=15.77`, and `/` is at **`99%` (`23G` free of `1.9T`)**.
- **R02 HostGuard boot trend**: `0` USB/xHCI/DMAR kernel faults across `4h 29m`, but **`268/273` (`98.2%`)** observe cycles fired `kind=resource_pressure` (`signal=storage`, `killProposed=false`, `63` tickets).

<!-- docs:section hypotheses -->
## Hypotheses
Persistent `/` storage saturation (`99%`, `23G` free) is the direct trigger behind `98.2%` of HostGuard `resource_pressure` tickets; controlled `fixos` cleanup by the owner would test whether `resource_pressure` alerts clear.

<!-- docs:section limitations -->
## Limitations
- Current boot uptime is `4h 29m`; `24h` and `48h` resilience soak windows remain `NOT_RUN`.
- Clean observer slots do not prove Reactor execution completion or criterion acceptance.

<!-- docs:section recommendations -->
## Recommendations
1. Keep `URTLog #354` deployed without re-applying the index patch; track `p50/p95` wall-clock latency alongside `READ_ERROR=0`.
2. Do not claim `HostGuard G01` resolved until `/` storage pressure (`99%`) is remediated and a `24h/48h` soak completes without load/swap/USB regressions.
