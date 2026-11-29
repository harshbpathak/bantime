# GET /api/board: payload contract

`bantime board` serves one JSON object at `GET /api/board` (`Content-Type: application/json`,
`Cache-Control: no-store`). `bantime report` writes the same object to `board.json` next to
`report.json`, and `bantime board --snapshot PATH` serves that file unchanged. The page reads
nothing else.

Rules the page can rely on:

- Every lift, interval and chance to win is copied from Flagsmith's experiment results
  endpoint. Nothing on the server computes statistics. The only arithmetic is `mean = sum / n`
  per arm and the reconciliation `diff` (a subtraction of two counts).
- The payload never holds an API key, an environment key or an IP address. Host entries hold
  counters and aggregates only. As a last guard the server replaces any string that looks like
  an IPv4/IPv6 address, a `ser.` key or the board's own key with `"[redacted]"`.
- Keys are only ever added. A key listed here is never renamed or removed. Treat unknown keys
  as optional and ignore them.
- `null` means "unknown" or "Flagsmith has not computed it". Render it as "collecting data" or
  "n/a", never as zero.
- The words "winner" and "significant" appear nowhere in the payload.

## Top level

| Key | Type | Meaning |
|---|---|---|
| `version` | string | Bantime version that built the payload. |
| `data_source` | string | The operator's label, e.g. `"live"`, `"live traffic"`, `"lab simulation, lab run 11"`. |
| `note` | string | One sentence the operator wants shown beside the label (may be `""`). |
| `generated_epoch` | int | Unix seconds when the payload was built. |
| `thresholds` | object | `{"min_identities_per_arm": 50, "min_conversions": 5, "win_probability": 0.95}`: Flagsmith's display floors, for explaining "collecting data". |
| `experiments` | object | Keyed by experiment key: `"main"`, `"aa"`, `"net24"` (any may be missing). See below. |
| `aa` | object or null | A/A status: `{"state": "missing"\|"collecting"\|"computed", "text": string, "values": [{"metric", "arm", "chance_to_win", "lift", "ci_low", "ci_high"}]}`. |
| `hosts` | list | One entry per host status URL. See below. |
| `tarpit_open_sockets_total` | int | Sum of `tarpit.open_sockets` over reachable hosts (host-side). |
| `tarpit_peak_open_sockets_max` | int | Max of `tarpit.peak_open_sockets` over reachable hosts (host-side). |
| `error` | string or null | Set when the last Flagsmith read failed (live) or the snapshot file could not be read; the rest of the payload is then the last good data, if any. |
| `mode` | `"live"` or `"snapshot"` | **Added.** `"live"`: built from Flagsmith by the running board. `"snapshot"`: a `board.json` written by `bantime report` and served by `bantime board --snapshot`. |
| `snapshot_of` | object or null | **Added.** `null` in live mode. In snapshot mode: `{"label": string, "results_as_of": {"main": string\|null, ...}, "generated_epoch": int}`: the report label and Flagsmith's `as_of` per experiment that the snapshot was taken from. |
| `provenance` | `"live"`, `"lab"` or `"planted"` | **Added.** Derived from `data_source` (case-insensitive): contains `"planted"` gives `"planted"`, else contains `"lab"` gives `"lab"`, else `"live"`. |
| `reconciliation_tolerance` | object | **Added.** `{"absolute": 2, "relative": 0.01, "rule": "abs(diff) <= max(absolute, relative * host_sent)"}`. The same object is repeated on each experiment. |
| `hosts_unreachable` | int | **Added.** Number of host status URLs that did not answer. When it is above 0, reconciliation `host_sent` values may be partial (see `host_complete`). |

When the very first Flagsmith read fails, the payload is the minimal error shape:
`{"experiments": {}, "hosts": [], "aa": null, "data_source", "mode", "snapshot_of", "provenance", "reconciliation_tolerance", "error"}`.

## `experiments.<key>`

| Key | Type | Meaning |
|---|---|---|
| `key` | string | `"main"`, `"aa"` or `"net24"`. |
| `title` | string | Human title, e.g. `"Main experiment (unit: one IP)"`. |
| `flag` | string | Flagsmith flag name. |
| `experiment_id` | int | Flagsmith experiment id. |
| `name` | string | Flagsmith experiment name. |
| `status` | string | Flagsmith status (`"created"`, `"running"`, `"ended"`, ...). |
| `started_at`, `ended_at` | string or null | From Flagsmith. |
| `rollout_decision`, `rollout_variant` | string or null | From Flagsmith. |
| `arm_labels` | object | Variant key to display label, e.g. `{"control": "ban_10m (control)", "ban_24h": "ban_24h", "tarpit": "tarpit"}`. |
| `results_as_of`, `results_is_final`, `results_last_error_at` | | From Flagsmith's computed results record. |
| `exposures_as_of` | string or null | From Flagsmith's computed exposures record. |
| `excluded_identities` | int or null | Identities Flagsmith quarantined (saw more than one arm). |
| `exposures_timeseries` | list | `[{"bucket": string, "new_identities": {"<variant>": int}}]`, Flagsmith's hourly buckets. |
| `identities` | object | Variant key to identity count (largest `n` over metrics). |
| `srm_p_value` | number or null | From Flagsmith (null for API-created experiments). |
| `metrics` | list | Primary metric first. See below. |
| `provenance` | `"live"`, `"lab"` or `"planted"` | **Added.** Same derivation as the top-level key. |
| `reconciliation` | list | **Added.** See below. Empty when the experiment has no results yet. |
| `reconciliation_tolerance` | object | **Added.** Same object as the top level. |
| `arm_policies` | object | **Added.** Variant key to the flag value (policy JSON string) as `bantime setup` creates it, e.g. `{"control": "{\"mode\": \"ban\", \"seconds\": 600}", ...}`. This is the configured value, not read back from Flagsmith. |

### `metrics[]`

`{"metric_id", "name", "role": "primary"|"secondary", "aggregation": "occurrence"|"count"|..., "direction", "expected_direction", "variants": {"<variant>": {"n": int, "sum": number|null, "mean": number|null}}, "inference": {"<variant>": null | {"lift", "ci_low", "ci_high", "chance_to_win", "verdict": "computed"|"collecting data"}}, "conversions_timeseries": list|null}`

`inference` has an entry for every non-control arm; `null` means Flagsmith has not computed
inference for that arm yet ("collecting data").

### `reconciliation[]` (added)

Flagsmith's event sum beside what the hosts say they sent, so a duplicate or lost batch shows.
One row per metric and arm, plus one `"all"` row per metric:

```json
{
  "metric": "bantime_knocks",
  "event": "knock",
  "arm": "tarpit",
  "basis": "per_arm",
  "flagsmith_sum": 50.0,
  "host_sent": 49,
  "host_source": "per_arm_local",
  "hosts_reporting": 2,
  "host_complete": true,
  "diff": 1.0,
  "within_tolerance": true
}
```

- `metric`: Flagsmith metric name (`bantime_returned`, `bantime_knocks`, `bantime_guesses`).
  `event`: the host event behind it (`returned`, `knock`, `guess`).
- `arm`: a variant key, or `"all"` for the across-arms row.
- `basis`:
  - `"per_arm"`: host side is `per_arm_local[arm]` summed over reachable hosts whose `flag`
    matches the experiment. These are the events each host recorded per arm after exposure.
    They include events suppressed while the kill switch was on and events that failed to
    queue, so they can exceed what was delivered. Host variant `ban_10m` is matched to
    Flagsmith's `control`; a host arm Flagsmith does not list gets a row with
    `flagsmith_sum: null`.
  - `"all_arms"`: the host side has delivery counters per event only, not per arm, so this row
    reconciles the metric across all arms: `flagsmith_sum` is the sum over every arm and
    `host_sent` is `event_delivery.by_event[event]` (batches the events API accepted) summed
    over matching hosts, or `counters.events_sent[event]` when a host has no delivery stats.
- `host_source`: which host field was used: `"per_arm_local"`, `"event_delivery.by_event"`,
  `"counters.events_sent"`, both of the last two joined by `+` when hosts differ, or `null`
  when no host reported.
- `flagsmith_sum`: the variant's `sum` from Flagsmith's results (for the Occurrence metric this
  is the number of identities that converted). `null` when Flagsmith has none.
- `host_sent`: integer, or `null` when no reachable host reported this experiment.
- `hosts_reporting`: reachable hosts that matched this experiment's flag.
- `host_complete`: `false` when any host status URL was unreachable (its counts are missing,
  so `host_sent` may be low); `within_tolerance` is then `null`.
- `diff`: `flagsmith_sum - host_sent`, or `null` if either side is unknown. Positive means
  Flagsmith holds more than the hosts sent (duplicates); negative means fewer (lost, or the
  results were computed before the latest events arrived: compare `results_as_of` with
  `generated_epoch`).
- `within_tolerance`: `true` when `abs(diff) <= max(absolute, relative * host_sent)` with the
  stated tolerance, `false` beyond it, `null` when unknown or not comparable.
- `comparable`: **Added.** `false` for the Occurrence metric (`bantime_returned`) when more than
  one host reports the flag: Flagsmith counts each converting identity once, while every host
  sends its own `returned` for an identity that came back to it, so `host_sent` can exceed
  `flagsmith_sum` without any loss. `within_tolerance` is then `null`. `true` otherwise.
- `explanation`: **Added**, per-arm rows only. A string when the row is `false` and Flagsmith is
  low by no more than the matching hosts' `event_delivery.dropped_uncertain` (batches the
  at-most-once sender gave up on without a confirmed answer; it never re-sends them, so
  Flagsmith can only be low): `"explained: N events dropped by the at-most-once sender (never
  sent twice, so Flagsmith can only be low)"`, N being that dropped count. `within_tolerance`
  stays `false`, because those events are lost. `null` otherwise.

Expected, harmless differences: Flagsmith drops quarantined identities (`excluded_identities`)
and computes results on a schedule, while host counters are read live.

## `hosts[]`

Each entry is the host's own status object (`board_data.host_status`), plus `"reachable": true`
and `"name": "host N"`; or `{"reachable": false, "error": "<exception class>", "name": "host N"}`.
Fields the page may use: `host_group`, `flag`, `unit`, `namespace`, `mode`, `time_scale`,
`host_seconds_per_hour`, `return_window_host_seconds`, `tarpit` (`open_sockets`,
`peak_open_sockets`, ...), `uptime_seconds`, `knock_source`, `flagsmith_document_loaded`,
`event_delivery` (`queued`, `delivered`, `dropped_uncertain`, `dropped_rejected`,
`dropped_overflow`, `retried_batches`, `by_event`), `killswitch`, `counters`, `per_arm_local`
(`{"<variant>": {"identities", "knocks", "guesses", "returned"}}`), `decisions`,
`arrivals_per_hour`, `independence`, `nft`. All are host-side counts, not Flagsmith numbers.

## Snapshot mode

`bantime report` writes `board.json` with `"mode": "snapshot"` and `snapshot_of` filled in,
next to `report.json`, `report.md` and `share-card.svg` in `--out` (default `.run/report`).
A host URL that `report --hosts` cannot reach is kept in `hosts` as `{"reachable": false, ...}`
so that `host_complete` is false.
`bantime board --snapshot PATH` needs no Flagsmith key, serves the file's object unchanged
(adding `"error": null` if absent), and re-reads it when its modification time or size changes.
If the file becomes unreadable or invalid, the last good object is served with `error` set.
