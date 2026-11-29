**Main experiment (unit: one IP)**, `bantime_returned` as Flagsmith reports it (results as of 2026-11-29T13:08:25.651071Z)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (control) | `{"mode": "ban", "seconds": 600}` | 100 | 65/100 | baseline | baseline | baseline | lab |
| ban_24h | `{"mode": "ban", "seconds": 86400}` | 93 | 58/93 | -4.1% | -24.7% to +16.5% | 65.0% | lab |
| tarpit | `{"mode": "tarpit", "seconds": 86400}` | 96 | 63/96 | +1.0% | -19.7% to +21.7% | 46.4% | lab |

**A/A run (two identical 10-minute bans)**, `bantime_returned` as Flagsmith reports it (results as of 2026-11-29T13:08:29.909586Z)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (A, control) | `{"mode": "ban", "seconds": 600}` | 100 | 91/100 | baseline | baseline | baseline | lab |
| ban_10m (B) | `{"mode": "ban", "seconds": 600}` | 106 | 90/106 | -6.7% | -16.2% to +2.8% | 91.7% | lab |

**Independence check (unit: one /24)**, `bantime_returned` as Flagsmith reports it (results as of 2026-11-29T13:08:32.472230Z)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (control) | `{"mode": "ban", "seconds": 600}` | 13 | 13/13 | baseline | baseline | baseline | lab |
| ban_24h | `{"mode": "ban", "seconds": 86400}` | 14 | 14/14 | Flagsmith returned null. | Flagsmith returned null. | Flagsmith returned null. | lab |
| tarpit | `{"mode": "tarpit", "seconds": 86400}` | 14 | 14/14 | Flagsmith returned null. | Flagsmith returned null. | Flagsmith returned null. | lab |

