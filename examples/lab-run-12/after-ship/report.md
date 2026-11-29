<!-- bantime:results-lab:start -->

**Data source: lab simulation, lab run 12.** Scripted bots in docker on one machine; time compressed so one real hour = 10 s. These numbers show the pipeline works; they say nothing about real attackers. Read after the main experiment was completed with ban_24h rolled out (`lab/run.py ship`). Host-side counts are the capture taken at the end of the demo (examples/lab-run-12/report.json, `hosts`), because edge-1 and edge-2 were recreated afterwards for the planted run.

Every number below was copied from Flagsmith's experiment results endpoint by `bantime report`; lower is better for all three metrics. Flagsmith computes no inference (lift, interval, chance to win) until each arm has 50 identities (and, for the Occurrence metric, 5 conversions); where it computed none, the tables say "Flagsmith returned null."

#### Results table (primary metric)

**Main experiment (unit: one IP)**, `bantime_returned` as Flagsmith reports it (results as of 2026-11-29T13:41:02.749954Z)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (control) | `{"mode": "ban", "seconds": 600}` | 100 | 65/100 | baseline | baseline | baseline | lab |
| ban_24h | `{"mode": "ban", "seconds": 86400}` | 93 | 58/93 | -4.1% | -24.7% to +16.5% | 65.0% | lab |
| tarpit | `{"mode": "tarpit", "seconds": 86400}` | 96 | 63/96 | +1.0% | -19.7% to +21.7% | 46.4% | lab |

**A/A run (two identical 10-minute bans)**, `bantime_returned` as Flagsmith reports it (results as of 2026-11-29T13:48:38.890491Z)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (A, control) | `{"mode": "ban", "seconds": 600}` | 100 | 91/100 | baseline | baseline | baseline | lab |
| ban_10m (B) | `{"mode": "ban", "seconds": 600}` | 106 | 90/106 | -6.7% | -16.2% to +2.8% | 91.7% | lab |

**Independence check (unit: one /24)**, `bantime_returned` as Flagsmith reports it (results as of 2026-11-29T13:48:41.563211Z)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (control) | `{"mode": "ban", "seconds": 600}` | 13 | 13/13 | baseline | baseline | baseline | lab |
| ban_24h | `{"mode": "ban", "seconds": 86400}` | 14 | 14/14 | Flagsmith returned null. | Flagsmith returned null. | Flagsmith returned null. | lab |
| tarpit | `{"mode": "tarpit", "seconds": 86400}` | 14 | 14/14 | Flagsmith returned null. | Flagsmith returned null. | Flagsmith returned null. | lab |

#### Main experiment (unit: one IP)

Flag `bantime_ssh_offender_policy`, experiment "bantime main lab run 2" (id 4), status **completed**, rolled out: ban_24h.

| Arm | Identities | bantime_returned (share) | bantime_guesses (mean per identity) | bantime_knocks (mean per identity) |
|---|---:|---:|---:|---:|
| ban_10m (control) | 100 | 65.0% (65/100) | 19.76 | 19.22 |
| ban_24h | 93 | 62.4% (58/93) | 4.69 | 8.23 |
| tarpit | 96 | 65.6% (63/96) | 5.07 | 8.97 |

| Metric | Arm vs control | Lift | 95% interval | Chance to win |
|---|---|---:|---|---:|
| bantime_returned (primary) | tarpit | +1.0% | -19.7% to +21.7% | 46.4% |
| bantime_returned (primary) | ban_24h | -4.1% | -24.7% to +16.5% | 65.0% |
| bantime_guesses (secondary) | tarpit | -74.3% | -79.4% to -69.3% | 100.0% |
| bantime_guesses (secondary) | ban_24h | -76.3% | -81.1% to -71.5% | 100.0% |
| bantime_knocks (secondary) | tarpit | -53.3% | -62.0% to -44.7% | 100.0% |
| bantime_knocks (secondary) | ban_24h | -57.2% | -65.4% to -49.0% | 100.0% |

Count metrics (`bantime_knocks`, `bantime_guesses`) are sent at most once, so a slow Flagsmith can make them slightly low, never high; the primary `bantime_returned` (Occurrence) counts each identity once.

_Flagsmith did not finish a fresh computation for this experiment during the report; the numbers above are as of 2026-11-29T13:41:02.749954Z._

**Event reconciliation, Main experiment (unit: one IP).** Flagsmith's sum beside the host-side count, flagged when abs(diff) <= max(absolute, relative * host_sent) fails (absolute 2, relative 0.01). Per-arm rows use each host's per-arm counts; the "all arms" row uses the hosts' delivery counters, which exist per event only.

| Metric | Arm | Flagsmith sum | Host count | Host source | Diff | Within tolerance |
|---|---|---:|---:|---|---:|---|
| bantime_returned | ban_10m (control) | 65 | 124 | per_arm_local | -59 | not comparable (each host sends its own returned for the same identity) |
| bantime_returned | ban_24h | 58 | 112 | per_arm_local | -54 | not comparable (each host sends its own returned for the same identity) |
| bantime_returned | tarpit | 63 | 124 | per_arm_local | -61 | not comparable (each host sends its own returned for the same identity) |
| bantime_returned | all arms | 186 | 351 | event_delivery.by_event | -165 | not comparable (each host sends its own returned for the same identity) |
| bantime_guesses | ban_10m (control) | 1976 | 2050 | per_arm_local | -74 | **NO**; explained: 215 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_guesses | ban_24h | 436 | 452 | per_arm_local | -16 | **NO**; explained: 215 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_guesses | tarpit | 487 | 498 | per_arm_local | -11 | **NO**; explained: 215 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_guesses | all arms | 2899 | 2899 | event_delivery.by_event | +0 | yes |
| bantime_knocks | ban_10m (control) | 1922 | 1981 | per_arm_local | -59 | **NO**; explained: 215 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_knocks | ban_24h | 765 | 797 | per_arm_local | -32 | **NO**; explained: 215 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_knocks | tarpit | 861 | 875 | per_arm_local | -14 | **NO**; explained: 215 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_knocks | all arms | 3548 | 3548 | event_delivery.by_event | +0 | yes |

#### A/A run (two identical 10-minute bans)

Flag `bantime_ssh_offender_policy_aa`, experiment "bantime aa lab run 2" (id 5), status **running**.

| Arm | Identities | bantime_returned (share) | bantime_guesses (mean per identity) | bantime_knocks (mean per identity) |
|---|---:|---:|---:|---:|
| ban_10m (A, control) | 100 | 91.0% (91/100) | 14.55 | 14.21 |
| ban_10m (B) | 106 | 84.9% (90/106) | 14.02 | 13.63 |

| Metric | Arm vs control | Lift | 95% interval | Chance to win |
|---|---|---:|---|---:|
| bantime_returned (primary) | ban_10m (B) | -6.7% | -16.2% to +2.8% | 91.7% |
| bantime_guesses (secondary) | ban_10m (B) | -3.7% | -12.9% to +5.6% | 78.0% |
| bantime_knocks (secondary) | ban_10m (B) | -4.1% | -13.4% to +5.2% | 80.5% |

Count metrics (`bantime_knocks`, `bantime_guesses`) are sent at most once, so a slow Flagsmith can make them slightly low, never high; the primary `bantime_returned` (Occurrence) counts each identity once.

_Flagsmith did not finish a fresh computation for this experiment during the report; the numbers above are as of 2026-11-29T13:48:38.890491Z._

**Event reconciliation, A/A run (two identical 10-minute bans).** Flagsmith's sum beside the host-side count, flagged when abs(diff) <= max(absolute, relative * host_sent) fails (absolute 2, relative 0.01). Per-arm rows use each host's per-arm counts; the "all arms" row uses the hosts' delivery counters, which exist per event only.

| Metric | Arm | Flagsmith sum | Host count | Host source | Diff | Within tolerance |
|---|---|---:|---:|---|---:|---|
| bantime_returned | ban_10m (A, control) | 91 | 91 | per_arm_local | +0 | yes |
| bantime_returned | ban_10m (B) | 90 | 92 | per_arm_local | -2 | yes |
| bantime_returned | all arms | 181 | 181 | event_delivery.by_event | +0 | yes |
| bantime_guesses | ban_10m (A, control) | 1455 | 1485 | per_arm_local | -30 | **NO**; explained: 141 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_guesses | ban_10m (B) | 1486 | 1526 | per_arm_local | -40 | **NO**; explained: 141 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_guesses | all arms | 2941 | 2941 | event_delivery.by_event | +0 | yes |
| bantime_knocks | ban_10m (A, control) | 1421 | 1454 | per_arm_local | -33 | **NO**; explained: 141 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_knocks | ban_10m (B) | 1445 | 1481 | per_arm_local | -36 | **NO**; explained: 141 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_knocks | all arms | 2866 | 2866 | event_delivery.by_event | +0 | yes |

#### Independence check (unit: one /24)

Flag `bantime_ssh_offender_policy_net24`, experiment "bantime net24 lab run 2" (id 6), status **running**.

| Arm | Identities | bantime_returned (share) | bantime_guesses (mean per identity) | bantime_knocks (mean per identity) |
|---|---:|---:|---:|---:|
| ban_10m (control) | 13 | 100.0% (13/13) | 80.62 | 79.77 |
| ban_24h | 14 | 100.0% (14/14) | 31.36 | 44.93 |
| tarpit | 14 | 100.0% (14/14) | 30.93 | 45.14 |

| Metric | Arm vs control | Lift | 95% interval | Chance to win |
|---|---|---:|---|---:|
| bantime_returned (primary) | tarpit | Flagsmith returned null. | | |
| bantime_returned (primary) | ban_24h | Flagsmith returned null. | | |
| bantime_guesses (secondary) | tarpit | Flagsmith returned null. | | |
| bantime_guesses (secondary) | ban_24h | Flagsmith returned null. | | |
| bantime_knocks (secondary) | tarpit | Flagsmith returned null. | | |
| bantime_knocks (secondary) | ban_24h | Flagsmith returned null. | | |

Count metrics (`bantime_knocks`, `bantime_guesses`) are sent at most once, so a slow Flagsmith can make them slightly low, never high; the primary `bantime_returned` (Occurrence) counts each identity once.

_Flagsmith did not finish a fresh computation for this experiment during the report; the numbers above are as of 2026-11-29T13:48:41.563211Z._

**Event reconciliation, Independence check (unit: one /24).** Flagsmith's sum beside the host-side count, flagged when abs(diff) <= max(absolute, relative * host_sent) fails (absolute 2, relative 0.01). Per-arm rows use each host's per-arm counts; the "all arms" row uses the hosts' delivery counters, which exist per event only.

| Metric | Arm | Flagsmith sum | Host count | Host source | Diff | Within tolerance |
|---|---|---:|---:|---|---:|---|
| bantime_returned | ban_10m (control) | 13 | 13 | per_arm_local | +0 | yes |
| bantime_returned | ban_24h | 14 | 14 | per_arm_local | +0 | yes |
| bantime_returned | tarpit | 14 | 14 | per_arm_local | +0 | yes |
| bantime_returned | all arms | 41 | 41 | event_delivery.by_event | +0 | yes |
| bantime_guesses | ban_10m (control) | 1048 | 1057 | per_arm_local | -9 | yes |
| bantime_guesses | ban_24h | 439 | 443 | per_arm_local | -4 | yes |
| bantime_guesses | tarpit | 433 | 434 | per_arm_local | -1 | yes |
| bantime_guesses | all arms | 1920 | 1920 | event_delivery.by_event | +0 | yes |
| bantime_knocks | ban_10m (control) | 1037 | 1049 | per_arm_local | -12 | **NO**; explained: 32 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_knocks | ban_24h | 629 | 633 | per_arm_local | -4 | yes |
| bantime_knocks | tarpit | 632 | 634 | per_arm_local | -2 | yes |
| bantime_knocks | all arms | 2298 | 2298 | event_delivery.by_event | +0 | yes |

**A/A status:** Two identical 10-minute-ban arms, as Flagsmith reports them: bantime_returned: chance to win 91.7%, lift -6.7% (-16.2% to +2.8%); bantime_guesses: chance to win 78.0%, lift -3.7% (-12.9% to +5.6%); bantime_knocks: chance to win 80.5%, lift -4.1% (-13.4% to +5.2%).

#### How independent are the units? (host-side counts, not from Flagsmith)

| Host group | Flag | Unit | Exposed identities | Distinct /24s | Largest /24 | Tarpit peak open sockets |
|---|---|---|---:|---:|---:|---:|
| production | `bantime_ssh_offender_policy` | ip | 272 | 77 | 6 | 17 |
| staging | `bantime_ssh_offender_policy` | ip | 208 | 45 | 6 | 19 |
| production | `bantime_ssh_offender_policy_aa` | ip | 206 | 40 | 6 | 0 |
| production | `bantime_ssh_offender_policy_net24` | net24 | 41 | 41 | 1 | 17 |

<!-- bantime:results-lab:end -->
