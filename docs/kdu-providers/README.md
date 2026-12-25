# KDU Provider Sweep Reports

Measured compatibility results for KDU providers using [`src/tools/kdu_sweep/KduSweep.cpp`](../../src/tools/kdu_sweep/KduSweep.cpp).

## Runs

| Mode | OS | Total | PASS | FAIL | TIMEOUT | CRASHED | Report |
|---|---|---:|---:|---:|---:|---:|---|
| `KDUDisableProcessProtection` | Windows 10 Pro Build 19045 x64 | 69 | 32 | 30 | 2 | 5 | [win10-19045-dkom.md](win10-19045-dkom.md) |
| `KDUMapDriverFromMemory` | Windows 10 Pro Build 19045 x64 | 69 | 36 | 17 | 13 | 3 | [win10-19045-map.md](win10-19045-map.md) |

## Regenerating Reports

```powershell
.\scripts\generate_provider_report.ps1 -DataDir <path-to-test-data> -OutDir docs\kdu-providers
```

Raw test CSVs and logs are kept outside Git under `out\provider_sweep\`.

`<path-to-test-data>` must contain each referenced CSV and a `runs.json` array with fields `mode`, `title`, `report`, `csv`, `api`, `environment` (key/value map), and optional `notes`.
