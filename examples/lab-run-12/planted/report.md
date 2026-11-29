<!-- bantime:results-lab:start -->

**Data source: PLANTED positive control, lab simulation.** PLANTED: the only attackers are reactive bots built to leave for good after a long ban or a tarpit hang and to keep returning after a 10-minute ban (lab/attacker/bots.py, reactive_verdict), so this effect was put there on purpose to test detection. Scripted bots in docker on one machine; time compressed so one real hour = 10 s. These numbers show the pipeline works; they say nothing about real attackers.

Every number below was copied from Flagsmith's experiment results endpoint by `bantime report`; lower is better for all three metrics. Flagsmith computes no inference (lift, interval, chance to win) until each arm has 50 identities (and, for the Occurrence metric, 5 conversions); where it computed none, the tables say "Flagsmith returned null."

#### Results table (primary metric)

**Main experiment (unit: one IP)**, `bantime_returned` as Flagsmith reports it (results as of 2026-11-29T13:20:46.100872Z)

| Arm | Policy JSON | Identities | Returned (sum/n) | Lift | 95% interval | Chance to win | Provenance |
|---|---|---:|---:|---:|---|---:|---|
| ban_10m (control) | `{"mode": "ban", "seconds": 600}` | 113 | 113/113 | baseline | baseline | baseline | planted |
| ban_24h | `{"mode": "ban", "seconds": 86400}` | 119 | 32/119 | -73.1% | -81.1% to -65.1% | 100.0% | planted |
| tarpit | `{"mode": "tarpit", "seconds": 86400}` | 88 | 21/88 | -76.1% | -85.1% to -67.2% | 100.0% | planted |

#### Main experiment (unit: one IP)

Flag `bantime_ssh_offender_policy`, experiment "bantime main planted run 1" (id 7), status **running**.

| Arm | Identities | bantime_returned (share) | bantime_guesses (mean per identity) | bantime_knocks (mean per identity) |
|---|---:|---:|---:|---:|
| ban_10m (control) | 113 | 100.0% (113/113) | 43.16 | 42.37 |
| ban_24h | 119 | 26.9% (32/119) | 3.43 | 11.52 |
| tarpit | 88 | 23.9% (21/88) | 2.61 | 5.66 |

| Metric | Arm vs control | Lift | 95% interval | Chance to win |
|---|---|---:|---|---:|
| bantime_returned (primary) | tarpit | -76.1% | -85.1% to -67.2% | 100.0% |
| bantime_returned (primary) | ban_24h | -73.1% | -81.1% to -65.1% | 100.0% |
| bantime_guesses (secondary) | tarpit | -93.9% | -95.6% to -92.3% | 100.0% |
| bantime_guesses (secondary) | ban_24h | -92.1% | -93.9% to -90.3% | 100.0% |
| bantime_knocks (secondary) | tarpit | -86.6% | -89.7% to -83.5% | 100.0% |
| bantime_knocks (secondary) | ban_24h | -72.8% | -78.2% to -67.4% | 100.0% |

Count metrics (`bantime_knocks`, `bantime_guesses`) are sent at most once, so a slow Flagsmith can make them slightly low, never high; the primary `bantime_returned` (Occurrence) counts each identity once.

**Event reconciliation, Main experiment (unit: one IP).** Flagsmith's sum beside the host-side count, flagged when abs(diff) <= max(absolute, relative * host_sent) fails (absolute 2, relative 0.01). Per-arm rows use each host's per-arm counts; the "all arms" row uses the hosts' delivery counters, which exist per event only.

| Metric | Arm | Flagsmith sum | Host count | Host source | Diff | Within tolerance |
|---|---|---:|---:|---|---:|---|
| bantime_returned | ban_10m (control) | 113 | 225 | per_arm_local | -112 | not comparable (each host sends its own returned for the same identity) |
| bantime_returned | ban_24h | 32 | 63 | per_arm_local | -31 | not comparable (each host sends its own returned for the same identity) |
| bantime_returned | tarpit | 21 | 42 | per_arm_local | -21 | not comparable (each host sends its own returned for the same identity) |
| bantime_returned | all arms | 166 | 325 | event_delivery.by_event | -159 | not comparable (each host sends its own returned for the same identity) |
| bantime_guesses | ban_10m (control) | 4877 | 4924 | per_arm_local | -47 | yes |
| bantime_guesses | ban_24h | 408 | 414 | per_arm_local | -6 | **NO**; explained: 133 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_guesses | tarpit | 230 | 231 | per_arm_local | -1 | yes |
| bantime_guesses | all arms | 5515 | 5515 | event_delivery.by_event | +0 | yes |
| bantime_knocks | ban_10m (control) | 4788 | 4843 | per_arm_local | -55 | **NO**; explained: 133 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_knocks | ban_24h | 1371 | 1387 | per_arm_local | -16 | **NO**; explained: 133 events dropped by the at-most-once sender (never sent twice, so Flagsmith can only be low) |
| bantime_knocks | tarpit | 498 | 501 | per_arm_local | -3 | yes |
| bantime_knocks | all arms | 6657 | 6657 | event_delivery.by_event | +0 | yes |

**A/A status:** No A/A experiment found.

#### How independent are the units? (host-side counts, not from Flagsmith)

| Host group | Flag | Unit | Exposed identities | Distinct /24s | Largest /24 | Tarpit peak open sockets |
|---|---|---|---:|---:|---:|---:|
| production | `bantime_ssh_offender_policy` | ip | 320 | 40 | 8 | 24 |
| staging | `bantime_ssh_offender_policy` | ip | 319 | 40 | 8 | 30 |

<!-- bantime:results-lab:end -->
