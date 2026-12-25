# KDU Provider Sweep Reports

Measured compatibility results for KDU providers using [`src/tools/kdu_sweep/KduSweep.cpp`](../../src/tools/kdu_sweep/KduSweep.cpp).

## Runs

| Mode | OS | Total | PASS | FAIL | TIMEOUT | CRASHED | Report | Data |
|---|---|---:|---:|---:|---:|---:|---|---|
| `KDUDisableProcessProtection` | Windows 10 Pro Build 19045 x64 | 69 | 32 | 30 | 2 | 5 | [win10-19045-dkom.md](win10-19045-dkom.md) | [data/win10-19045-dkom.csv](data/win10-19045-dkom.csv) |
| `KDUMapDriverFromMemory` | Windows 10 Pro Build 19045 x64 | 69 | 36 | 17 | 13 | 3 | [win10-19045-map.md](win10-19045-map.md) | [data/win10-19045-map.csv](data/win10-19045-map.csv) |

## Regenerating Reports

```powershell
.\scripts\generate_provider_report.ps1 -DataDir docs\kdu-providers\data -OutDir docs\kdu-providers
```

All tables, counts, and status summaries are computed directly from the CSV files and `data/runs.json`.
