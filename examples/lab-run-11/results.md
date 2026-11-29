**Main experiment (unit: one IP)**, `bantime_returned` as Flagsmith reports it (results as of not computed yet)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (control) | `{"mode": "ban", "seconds": 600}` | 115 | 3/115 | baseline | baseline | baseline | lab |
| ban_24h | `{"mode": "ban", "seconds": 86400}` | 124 | 2/124 | collecting data | collecting data | collecting data | lab |
| tarpit | `{"mode": "tarpit", "seconds": 86400}` | 113 | 0/113 | collecting data | collecting data | collecting data | lab |

**A/A check (two identical 10-minute bans)**, `bantime_returned` as Flagsmith reports it (results as of not computed yet)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (A, control) | `{"mode": "ban", "seconds": 600}` | 47 | 2/47 | baseline | baseline | baseline | lab |
| ban_10m (B) | `{"mode": "ban", "seconds": 600}` | 58 | 3/58 | collecting data | collecting data | collecting data | lab |

**/24 check (unit: one /24 network)**, `bantime_returned` as Flagsmith reports it (results as of not computed yet)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (control) | `{"mode": "ban", "seconds": 600}` | 8 | 7/8 | baseline | baseline | baseline | lab |
| ban_24h | `{"mode": "ban", "seconds": 86400}` | 7 | 5/7 | collecting data | collecting data | collecting data | lab |
| tarpit | `{"mode": "tarpit", "seconds": 86400}` | 9 | 8/9 | collecting data | collecting data | collecting data | lab |

