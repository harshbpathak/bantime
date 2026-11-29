**Main experiment (unit: one IP)**, `bantime_returned` as Flagsmith reports it (results as of 2026-11-29T13:20:46.100872Z)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (control) | `{"mode": "ban", "seconds": 600}` | 113 | 113/113 | baseline | baseline | baseline | planted |
| ban_24h | `{"mode": "ban", "seconds": 86400}` | 119 | 32/119 | -73.1% | -81.1% to -65.1% | 100.0% | planted |
| tarpit | `{"mode": "tarpit", "seconds": 86400}` | 88 | 21/88 | -76.1% | -85.1% to -67.2% | 100.0% | planted |

