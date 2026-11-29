# Bantime features

Every feature in the code, grouped by area. Status labels come from the handover fact sheet
and mean exactly this:

- VERIFIED: a test in the suite, or a command run for the fact sheet, shows it working. The test is named.
- CODE ONLY: written, and nothing run for the fact sheet exercises it. Where the captured lab
  output in `.run/lab/` shows it ran once, that is noted as "captured".
- PARTIAL: some of it exists; what is missing is stated.
- MISSING: in the spec, not in the code.

The whole unit suite (`uv run pytest`) ends with `87 passed, 6 skipped`. The six skipped
tests are the lab integration tests in `tests/test_lab_integration.py`; they need the Docker
lab and a Flagsmith and have not been run with a saved result.

Paths are relative to `bantime/`. Module files are in `src/bantime/`.

## 1. Ban-path decision

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| fail2ban command action | fail2ban's `actionban` runs `bantime hook ban <ip>`. `actionunban` is empty: bans end through nft element timeouts. A command action, not the spec's Python action, so the package can live in a venv. | `action.d/bantime.conf` (rendered by `bantime init`) | `install.py` | VERIFIED as rendered (`test_init_renders_everything`, `bantime init --root`). Never run under a real fail2ban with a saved result. | none |
| Decision chain | Decides in this order: trusted, fixed mode, fallback, kill switch, Flagsmith. Applies the result through nft and records the exposure and decision in local state. Prints one JSON decision line. | `bantime hook ban <ip>` | `hook.py` | VERIFIED with fakes (17 tests in `tests/test_hook.py`, e.g. `test_enrolled_offender_gets_flag_policy_and_exposure_recorded`). The real path against Flagsmith is CODE ONLY; captured in `.run/lab/wave1.log` and `demo.log` (edge-1 enrolling into all three arms). | `get_experiment_flag` (assignment plus exposure), multivariate flag |
| Hand-off to the watcher | The hook passes the ban over the Unix socket `/run/bantime/hook.sock` (mode 0600) to the watcher, which holds a warm SDK client. If the socket is absent, the hook decides in-process with a new client and closes it. | `bantime hook ban <ip>` (`--in-process` skips the socket) | `hook.py`, `watcher.py` | CODE ONLY | same as above |
| Local evaluation | The SDK fetches the environment document with the server-side key, refreshes it every 10 s and evaluates in-process. Remote mode is kept (`local_evaluation = false`). Field guide measurement: 0.4 ms local against 315 ms remote per call. | config `[flagsmith]` | `gateway.py`, `config.py` | CODE ONLY (no unit test for `SdkGateway`) | server-side key (`ser.`), environment document, local evaluation |
| Policy values | Parses `{"mode":"ban"|"tarpit","seconds":N}` or `{"mode":"allow"}`, 1 s to 30 days, and defines the three arms. | used by hook and ship | `policy.py` | VERIFIED (`test_policy_parse`, `test_policy_rejects_bad_values`, `test_arms_are_valid_and_control_is_fail2ban_default`, `test_human_seconds`) | JSON values on multivariate variations |
| Value with no running experiment | A flag value served without a running experiment is applied but nobody is enrolled. | hook | `hook.py` | VERIFIED (`test_flag_value_without_running_experiment_is_applied_not_enrolled`) | flag value |
| First-exposure trait | Sends `bt_first_<flag>` (epoch seconds) when no earlier value was read, so a host can keep another host's first exposure. In local mode no traits are read back, so each host times from its own first exposure and re-sends the trait on every ban. | hook | `hook.py`, `gateway.py` | VERIFIED for the read path (`test_first_exposure_from_other_host_is_kept`). In local mode the trait is meaningless (known bug). | identity traits |
| `--jail` option | Accepted for fail2ban compatibility and ignored. | `bantime hook ban --jail` | `cli.py` | CODE ONLY (known gap) | none |

## 2. Attacker identity and privacy

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Salted-hash identities | HMAC-SHA256(fleet salt, `"ip:<addr>"`), truncated to 32 hex (128 bits), sent as `ip:<hash>`. A plain hash could be reversed by enumerating IPv4. | hook, watcher | `identity.py` | VERIFIED (`test_identity_is_salted_hash_not_raw_ip`, `test_identity_stable_and_salt_dependent`) | identities |
| Address normalisation | IPv4-mapped IPv6 becomes plain IPv4 before hashing. | internal | `identity.py` | VERIFIED (`test_ipv4_mapped_ipv6_normalises`) | none |
| Network identities | `net24:<hash>` for the /24 (IPv4) or /64 (IPv6); `ip:` and `net:` labels cannot collide. | `unit = net24` | `identity.py` | VERIFIED (`test_net24_groups_a_slash24_and_ipv6_slash64`, `test_ip_and_net_hashes_never_collide_by_label`) | identities |
| Salt file | Created or loaded with file mode 0600; an existing salt file is kept by `init`. | `bantime init` (`--salt`) | `identity.py`, `install.py` | VERIFIED (`test_salt_roundtrip_and_permissions`, `test_init_keeps_existing_salt`) | none |
| Identity namespace | Prefixes identities (`aa/ip:<hash>`) so the A/A host's attackers never mix with the main test. | config `experiment.namespace` | `identity.py`, `hook.py` | VERIFIED (`test_namespace_separates_identities`) | identities |
| Traits | Sends `bt_host_group`, `bt_net_plain` (hashed /24 without namespace) and `bt_first_<flag>`. | hook | `hook.py`, `gateway.py` | CODE ONLY | traits, segment matching |
| No addresses in output | Hook output and the status endpoint carry hashes only. | hook, `watch` | `hook.py`, `board_data.py` | VERIFIED (`test_summary_never_contains_address`) | none |
| Local state purge | Drops state rows whose `last_applied` is older than `privacy.retention` (259200 s, 3 days). | watcher housekeeping, every 600 s | `state.py`, `watcher.py` | CODE ONLY (`State.purge` has no test) | none |
| fail2ban database purge | `dbpurgeage = 259200` in `fail2ban.d/bantime.local`. | `bantime init` | `install.py` | VERIFIED as rendered (`bantime init --root`, `test_init_renders_everything`) | none |

## 3. Enforcement (nftables)

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Own table `inet bantime` | Renders the whole ruleset in its own table: `bt_knock` (prerouting, priority -160), `bt_tarpit` (nat prerouting, redirect :22 to :2222 for `@tarpit4/6`), `bt_filter` (trusted accept, `@ban4/6` drop on :22, :2222 only if redirected or from lo). | `bantime firewall show` | `nft.py` | VERIFIED (`test_ruleset_contains_the_contract`, `bantime firewall show` run) | none |
| Apply and remove | Loads the table atomically and carries over live ban and tarpit elements; removes it with one command. | `bantime firewall apply` / `remove` | `nft.py`, `cli.py` | CODE ONLY | none |
| Per-element timeouts | Ban and tarpit entries carry their own timeout, so the kernel lifts them even with every Bantime process stopped. Moves an address between sets atomically. | hook | `nft.py` | VERIFIED (`test_apply_moves_between_sets_atomically`, `test_apply_ipv6_uses_v6_sets_and_min_timeout`) | none |
| Set reading | Parses `nft -j` set output. | status, doctor, board data | `nft.py` | VERIFIED (`test_parse_set_json_real_nft_output`) | none |
| Release one address | Removes an address from the ban and tarpit sets. | `bantime release <ip>` | `nft.py`, `cli.py` | CODE ONLY | none |
| Firewall unit | `bantime-firewall` systemd oneshot, ordered before fail2ban. | `bantime init` | `install.py` | VERIFIED as rendered; never started | none |

## 4. Measurement (watcher, events, `returned`)

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Knock log rule | Every new SYN to :22 from a non-trusted source goes to NFLOG group 7 at priority -160, before any ban or redirect, so an attempt counts wherever it lands. | nft table | `nft.py` | VERIFIED (`test_ruleset_contains_the_contract`, `bantime firewall show`) | none |
| NFLOG reader | Pure-Python netlink reader (Linux, CAP_NET_ADMIN), yields source, source port and destination port per packet. | `bantime watch` | `nflog.py` | VERIFIED for parsing (`test_nflog_parses_v4_and_v6_in_one_buffer`, `test_nflog_config_messages_are_well_formed`, `test_nflog_ignores_non_tcp_and_garbage`). The socket is CODE ONLY; captured in `.run/lab/dead/aa-bantime-watch.log` ("reading connection attempts from NFLOG group 7"). | none |
| Kernel-log fallback | With `kernel_log` set, knocks are read from kernel log lines with prefix `bantime-knock`. | `bantime init --kernel-log` | `nft.py`, `logparse.py` | VERIFIED (`test_ruleset_kernel_log_fallback`, `test_kernel_log_line`) | none |
| sshd log parsing | Parses "Failed password / keyboard-interactive" lines, including "message repeated N times", from a file or the journal. | `bantime watch` | `logparse.py`, `watcher.py` | VERIFIED (`test_sshd_failed_password_lines`, `test_sshd_repeated_message_counts`, `test_sshd_non_guess_lines_ignored`) | none |
| Outcome rules | `knock` for each new attempt after exposure, `guess` for each failed password after exposure, `returned` once per identity for the first attempt at or after `return_window` (86400 s) since first exposure. | `bantime watch` | `outcomes.py`, `state.py` | VERIFIED (`test_attempt_before_exposure_counts_nothing`, `test_knock_inside_window_is_knock_only`, `test_knock_at_exactly_24h_is_returned`, `test_returned_sent_once`, `test_guess_never_triggers_returned`) | custom events feeding Occurrence and Count metrics |
| Retransmit dedupe | Counts a SYN retransmit once (identity plus source port, 180 s). | `bantime watch` | `outcomes.py` | VERIFIED (`test_deduper_counts_syn_retransmits_once`) | none |
| Pending buffer and cross-host replay | Attempts from identities not yet exposed on this host wait up to 900 s and are replayed if the hook exposes the identity here. | `bantime watch` | `outcomes.py`, `watcher.py` | VERIFIED (`test_pending_buffer_expires_and_takes`, `test_cross_host_return_is_replayed_when_exposure_arrives`, `test_local_first_exposure_drops_pre_exposure_pending`, `test_unexposed_ip_sends_nothing`) | none |
| Watcher logic | Knocks before and after exposure, guesses after exposure, trusted sources never counted, compressed lab window. | `bantime watch` | `watcher.py` | VERIFIED (`test_knocks_before_and_after_exposure`, `test_guesses_counted_after_exposure`, `test_trusted_never_counted`, `test_compressed_lab_window`) | none |
| Watcher process | Threads for NFLOG or kernel log, sshd log, kill-switch poll (5 s), housekeeping (replay each 1 s, purge each 600 s, status file), status HTTP endpoint, hook socket server. | `bantime watch`, unit `bantime-watch` | `watcher.py` | CODE ONLY (no tests for the `Agent` threads). Captured: a crash on "database is locked" in `.run/lab/dead/aa-bantime-watch.log`, fixed afterwards per the status notes with one locked SQLite connection and retry. | none |
| At-most-once event sender | Posts `{"events":[...]}` to `<base>/v1/events` itself, with a 60 s read timeout. Retries only on connect failure or refusal and HTTP 429/502/503/504, drops on read timeout, tags each event with `metadata.bantime_event_id`. Replaced the SDK path, whose 3 s timeout and retries stored duplicate batches. | `bantime watch` | `events.py` | VERIFIED (`test_payload_matches_sdk_shape_with_unique_id`, `test_delivered_once`, `test_read_timeout_is_never_resent`, `test_connect_timeout_and_503_are_retried`, `test_client_error_drops`, `test_batches_split`). Inference from the fact sheet: no captured Flagsmith report was made with this sender. | custom events endpoint |
| Local state | Per-host SQLite (WAL) with `exposures`, `decisions`, `meta`; hashes only. | hook, watcher | `state.py` | VERIFIED for counting (`test_state_independence_counts`); purge CODE ONLY | none |
| Host status | Status file `/run/bantime/agent.json` and HTTP endpoint on `127.0.0.1:9922` (no auth, no addresses): counters, per-arm counts, decisions, arrivals per hour, /24 independence, tarpit stats, nft counts. | `bantime status [--json]`, `:9922` | `watcher.py`, `board_data.py`, `cli.py` | `bantime status` VERIFIED for the watcher-absent path; the endpoint is CODE ONLY | none |
| Lab time scale | `time_scale` divides durations on the host only; flag values always carry real seconds. | config `policy.time_scale` | `config.py`, `hook.py` | VERIFIED (`test_time_scale_compresses_on_host_only`, `test_compressed_lab_window`) | none |

## 5. Tarpit

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Tarpit listener | asyncio, endlessh style: sends a random pre-banner line every `delay` (10 s) on :2222. Lines never start with `SSH-`. | `bantime tarpit`, unit `bantime-tarpit` | `tarpit.py` | Listener logic VERIFIED (`test_banner_lines_never_look_like_ssh_version`, `test_caps_and_drip`, `test_global_cap`). The command is CODE ONLY. | `tarpit` variation value |
| Connection caps | 1024 connections in total and 16 per source by default; the total is lowered to fit RLIMIT_NOFILE; SO_SNDBUF 1 per connection. | config `[tarpit]` | `tarpit.py` | Caps VERIFIED (`test_caps_and_drip`, `test_global_cap`); the RLIMIT lowering is CODE ONLY. Captured: "max 1024 clients, 16 per source, a line every 10.0s". | none |
| Tarpit redirect | A `tarpit` policy puts the address in `@tarpit4/6`, which nft redirects from :22 to :2222. | hook | `hook.py`, `nft.py` | VERIFIED (`test_tarpit_policy_goes_to_tarpit_set`, `test_ruleset_contains_the_contract`) | `tarpit` variation |
| Cost counters | Writes counters (no addresses) to `/run/bantime/tarpit.json`, including peak open sockets. | `bantime tarpit` | `tarpit.py`, `board_data.py` | CODE ONLY | none (reported as host-side) |
| Unit hardening | `bantime-tarpit` with MemoryMax 256M, LimitNOFILE 8192, ProtectSystem=strict. | `bantime init` | `install.py` | VERIFIED as rendered; never started | none |

## 6. Safety (fail-safe, kill switch, trusted networks)

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Fail-safe stock ban | If Flagsmith is unreachable at the decision, the flag call errors, no gateway is set up, the value is invalid, the flag is disabled or missing, or nft fails on a treatment, the address gets the stock ban (600 s) and nobody is enrolled. Once a host holds an environment document, it keeps deciding from it while Flagsmith is down. | hook | `hook.py` | VERIFIED (`test_flagsmith_unreachable_means_stock_ban_and_nobody_enrolled`, `test_flag_call_error_means_stock_ban`, `test_no_gateway_configured_means_stock_ban`, `test_invalid_flag_value_falls_back`, `test_disabled_or_missing_flag_falls_back`, `test_nft_failure_on_treatment_falls_back_to_stock_ban`). Lab test `test_flagsmith_unreachable_gives_stock_ban_without_enrolment` skipped. | none (works without Flagsmith) |
| No salt means stock ban | Without a salt the hook applies the stock ban. | hook | `hook.py` | CODE ONLY | none |
| Kill switch, host side | When `bantime_kill_switch` is on: stock ban for every new offender, no exposure, tarpitted addresses become stock bans, bans longer than the default are cut to it, events are suppressed. Hosts see it within the 10 s document refresh plus the 5 s poll. | watcher poll, hook | `hook.py`, `nft.py`, `watcher.py` | VERIFIED (`test_kill_switch_means_stock_ban_and_no_exposure`, `test_kill_switch_revert`, `test_kill_switch_suppresses_events`). Lab test `test_kill_switch_reverts_every_host` skipped; no captured run. | standard flag, `get_environment_flags` |
| Kill switch, owner side | Sets or reads the environment-level state of the flag. The Flagsmith experiment keeps running; it just stops receiving data. | `bantime killswitch on|off|status` | `cli.py`, `admin.py` | CODE ONLY | Admin API (feature states) |
| Local trusted list | `127.0.0.0/8`, `::1/128`, `--trusted` and the SSH client address are never banned, never enrolled and not logged by the knock rule (fail2ban `ignoreip`, nft sets, hook check). | `bantime init --trusted` | `config.py`, `hook.py`, `nft.py`, `install.py` | VERIFIED (`test_trusted_address_is_never_banned_nor_sent`, `test_trusted_never_counted`). Lab test `test_trusted_operator_never_banned` skipped. | none |
| Auto-trust the SSH client | `init` adds `$SSH_CLIENT` / `$SSH_CONNECTION` (/32 or /128) to the trusted list. | `bantime init` (`--no-trust-ssh-client` to skip) | `install.py` | CODE ONLY | none |
| `trusted-networks` segment | Segment on trait `bt_net_plain` IN the hashed trusted /24s (20 per condition; ranges wider than /16 refused; IPv6 left to the host), with an `{"mode":"allow"}` override on each policy flag created before the experiments start. | `bantime setup --trusted ... --salt-file ...` | `provision.py`, `admin.py` | PARTIAL: hashing VERIFIED (`test_trusted_segment_hashes_cover_the_range`), allow handling VERIFIED (`test_allow_from_trusted_segment_override_releases`). Creation CODE ONLY; captured in `up.log` and `demo.log`. The rule also matches `bt_trusted == true`, which no code sets. | segments, segment overrides, traits |
| `production-servers` segment | Trait `bt_host_group == production`, for a staged override before Complete. | `bantime setup` | `provision.py` | PARTIAL: created (captured), never exercised. It matches every host left on the default group. | segments |
| Doctor | Checks config, salt, SSH-client trust, nft table, fail2ban jail action, tarpit port, watcher status freshness, Flagsmith reachability and flag value, kill switch. Exit 1 on any failure. | `bantime doctor` | `doctor.py` | CODE ONLY (status notes say it passed on all four lab hosts; no saved output). Lab test `test_doctor_passes_on_every_lab_host` skipped. | environment flags |

## 7. Experiments (main, A/A, /24)

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Provisioning | Creates or finds project, environment, server key `bantime-hosts`, warehouse connection, 4 flags, 3 metrics, 2 segments, the trusted override and 3 experiments; optionally starts them; prints the host `init` line. Idempotent. | `bantime setup [--start] [--label] [--only main|aa|net24] [--write-json]` | `provision.py`, `admin.py` | CODE ONLY (no unit tests); captured in `up.log`, `demo.log`, `setup.json` | Admin API: projects, environments, keys, warehouse, flags, mv options, segments, overrides, metrics, experiments |
| Main experiment | Flag `bantime_ssh_offender_policy`: control `{"mode":"ban","seconds":600}`, `ban_24h` (86400 s ban), `tarpit` (86400 s tarpit); weights 33.33 / 33.33 and control the rest; all three metrics, `bantime_returned` first. | `bantime setup` | `provision.py` | CODE ONLY; captured for lab runs 11 and 12 | multivariate flag with keyed JSON variations, experiment, metrics, rollout |
| A/A experiment | Flag `bantime_ssh_offender_policy_aa` with two identical 600 s bans (`ban_10m_b` at 50.0), on its own host and namespace `aa`. | `bantime setup`, `bantime aa` | `provision.py`, `results.py` | PARTIAL: flag, experiment and namespace exist; no computed A/A result exists. The only captured report says "Collecting data" (47 and 58 identities; the control's 47 is under the 50 floor, and 2 and 3 returns are under the 5-conversion floor). | separate flag and experiment |
| /24 experiment | Flag `bantime_ssh_offender_policy_net24`, same arms, hosts with `unit = net24`. | `bantime setup`, `bantime init --unit net24` | `provision.py`, `identity.py` | PARTIAL: code exists; lab run 11 had 24 identities (8/7/9), far below the floor. | separate flag and experiment |
| Metrics | `bantime_returned` (Occurrence, down, event `returned`, attached first as primary), `bantime_knocks` and `bantime_guesses` (Count, down). | `bantime setup` | `provision.py` | CODE ONLY; captured run 11 lists metric 8 (`returned`) first | Occurrence and Count metrics |
| Independence report | /24 clustering of exposed identities from `state.db`: identities, distinct /24s, largest /24. | `bantime independence [--json]` | `state.py`, `board_data.py` | VERIFIED for the logic (`test_state_independence_counts`, `test_net24_unit_groups_neighbours`); the command was not run | none (host-side) |

## 8. Results and board

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Results shaping | Reads Flagsmith's results and exposures payload and reshapes it. Computes no statistics (only sum/n per arm), uses no winner label, shows "collecting data" when inference is null. | used by report, aa, board | `results.py` | VERIFIED (`test_shape_and_report_copy_flagsmith_numbers`) | experiment results and exposures endpoints |
| A/A status text | One line on whether the A/A run shows a difference. | `bantime aa [--refresh]` | `results.py`, `cli.py` | Text VERIFIED (`test_aa_status_reading`); command CODE ONLY | results endpoint |
| Refresh check | Asks Flagsmith to recompute, waits, and says so when `as_of` did not move. | `bantime report --refresh --wait 90` | `report.py`, `admin.py` | CODE ONLY; captured once in `.run/lab/report.log` (`as_of` moved for all three) | exposures/results refresh endpoints |
| Results board | stdlib HTTP server: `/`, `/static/*`, `/api/board`, `/healthz`; 30 s cache; optional refresh (minimum 300 s); CSP headers; keeps the admin key server-side. Plain tables. | `bantime board` (port 8150) | `board.py`, `board_static/`, `board_data.py` | PARTIAL: CODE ONLY with no tests; captured only as a started container in `up.log`. The design brief ("The Comparator", three.js) is not built. Not deployed. | results endpoints, refresh |

## 9. Report and ship

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Report | Writes `report.md` and `report.json` and optionally replaces the README block between `<!-- bantime:results-live:start/end -->` or `results-lab` markers. | `bantime report [--refresh] [--label] [--hosts URL] [--update-readme README.md]` | `report.py`, `results.py` | PARTIAL: markdown and README replacement VERIFIED (`test_shape_and_report_copy_flagsmith_numbers`, `test_readme_block_replacement`); the fetch is CODE ONLY, captured once (lab run 11). | results endpoint |
| Ship | Reads the value the flag now serves for this host (transient probe identity), writes `jail.d/bantime.local` and `bantime.toml`, prints a unified diff, commits if `/etc/fail2ban/.git` exists, reloads the sshd jail. A ban winner also becomes the fallback ban. Refuses while the identity is still in a running experiment or the flag is disabled. | `bantime ship [--fixed] [--policy JSON] [--no-commit] [--no-reload]` | `ship.py` | PARTIAL: diff and write VERIFIED (`test_ship_writes_reviewable_diff`, `test_ship_tarpit_fixed`, and a `ship --policy` run: `bantime 600 -> 86400`, second run "already shipped: no change"). Reading the flag and the git commit are CODE ONLY. Missing or wrong: etckeeper's `/etc/.git` is not detected, `bantime.toml` is never committed, `git add -A` commits unrelated changes, the config goes to `/etc/bantime/bantime.toml` even with a custom `BANTIME_CONFIG`. | Complete / rollout on the same flag, transient identity evaluation |
| Fixed mode | After `ship --fixed` the host applies `fixed_policy` and never asks Flagsmith. | `bantime ship --fixed` | `ship.py`, `hook.py` | VERIFIED on the hook side (`test_fixed_mode_never_calls_flagsmith`, `test_ship_tarpit_fixed`) | none after shipping |

## 10. CLI and config

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| CLI | `bantime [--version] [--config CONFIG] <command>`: 10 host commands and 5 owner commands. | `bantime`, `python -m bantime` | `cli.py`, `__main__.py` | VERIFIED: `--version` prints `bantime 0.1.0`; all 15 `--help` calls exit cleanly. Dispatch has no unit test. | none |
| Config file | Dataclasses loaded from and dumped to TOML at `/etc/bantime/bantime.toml` or `$BANTIME_CONFIG`, mode 0600; unknown keys rejected; events URL derived from the API URL. | `--config`, `$BANTIME_CONFIG` | `config.py` | VERIFIED (`test_config_roundtrip`, `test_config_rejects_unknown_keys`, `test_events_url_derivation`) | none |
| Environment overrides | `BANTIME_ENV_KEY` and `BANTIME_FLAGSMITH_URL` override the config on load; owner commands read `BANTIME_ADMIN_KEY`, `BANTIME_PROJECT`, `BANTIME_ENVIRONMENT`. | environment | `config.py`, `cli.py` | CODE ONLY | none |
| Terminal output | Colour unless `NO_COLOR`, aligned tables. | all commands | `ui.py` | CODE ONLY. Cosmetic bug: `init --help` prints the ellipsis in "ser.…" as a replacement character on the Windows console (VERIFIED). | none |

## 11. Lab

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Lab servers | 4 Debian bookworm containers with real sshd, fail2ban, nftables and rsyslog, set up by `bantime init`: `edge-1` (main, production), `edge-2` (main, staging), `edge-aa` (A/A, namespace `aa`), `edge-net` (net24). `/etc/fail2ban` is under git for `ship`. | `uv run python lab/run.py up` | `lab/server/`, `lab/docker-compose.yml` | CODE ONLY; captured in `up.log` ("edge-1 ready" ... "edge-net ready") | all of section 7 |
| Scripted bots | asyncssh bots: `scanners` (150 /24s x 1, one burst), `returners` (30 /24s x 3, back every 8 lab hours), `workers` (15 /24s x 3, one guess every ~90 lab minutes), plus a trusted `admin` mistyping. 285 attacker addresses per wave. Bots do not react to their arm. | `lab/run.py attack [--wave N]` | `lab/attacker/bots.py` | CODE ONLY; captured in `wave1.log` and `demo.log` | none |
| Lab runner | `demo`, `up`, `attack`, `report`, `failsafe`, `killswitch`, `ship`, `status`, `down`. `time_scale` 360 (one real hour = 10 s, 24 h window = 240 s), attack 480 s, 2 waves. `prepare` completes old lab experiments, turns the kill switch off and starts fresh "lab run N" experiments. | `uv run python lab/run.py <step>` | `lab/run.py` | PARTIAL: `demo`/`up`/`attack`/`report` captured (lab run 11 produced one report; lab run 12's report step failed on a refused connection to Flagsmith). No captured output for `failsafe`, `killswitch` or `ship`. | Admin API, experiments lifecycle |
| Lab integration tests | Doctor on every host, real fail2ban trip enrols, Flagsmith-unreachable stock ban, trusted operator, tarpit cap, kill switch. | `BANTIME_LAB=1 uv run pytest -m lab` | `tests/test_lab_integration.py` | CODE ONLY: all 6 skipped in the suite. `test_real_fail2ban_trip_enrols_and_applies_policy` checks the wrong address (`.7` against the bot's `.10`), so its privacy assertion is weak. | as above |

## 12. Deploy and packaging

| Feature | What it does | Command / entry point | Files | Status | Flagsmith features |
|---|---|---|---|---|---|
| Host install | Writes config, salt, nft file, fail2ban action, jail (`maxretry = 5`, `findtime = 10m`, `action = bantime`) and `fail2ban.d`, three systemd units; detects the sshd log; on a real host loads nft, enables units and restarts fail2ban. On non-POSIX it needs `--root`. | `sudo bantime init --flagsmith-url ... --env-key ...` | `install.py` | VERIFIED rendering (`test_init_renders_everything`, `test_init_keeps_existing_salt`, `bantime init --root`). Loading on a real host is CODE ONLY. | server-side key |
| Python package | `pyproject.toml` (hatchling, entry point `bantime`, Python 3.11+, `flagsmith>=6.7,<7`). | `pip install` | `pyproject.toml` | PARTIAL: builds as a project; not published to PyPI. Install from the repository until it is. | SDK dependency |
| Self-hosted Flagsmith compose | Flagsmith 2.295.2 with Experimentation, Postgres, task processor, the board, optional Caddy TLS profile. | `docker compose up -d` in `deploy/flagsmith/` | `deploy/flagsmith/docker-compose.yml`, `.env.example`, `Caddyfile` | CODE ONLY: never started | self-hosted Flagsmith, Experimentation, Postgres warehouse |
| Board image | Dockerfile for the board. | `docker compose up -d board` | `deploy/board/Dockerfile` | CODE ONLY: never built | none |
| Fleet guide | Provider-terms check, Flagsmith box, per-host install, start, failure table, ship, retention. | read it | `docs/DEPLOY.md` | Written. Some claims are stale: Flagsmith-down behaviour, the etckeeper commit, the unchecked PyPI name, and the salt passed on the command line (see the README's "Quick start: a real server"). | all |
| Real fleet | Several VPS hosts in different regions on one Flagsmith. | none | none | PARTIAL (spec item 6): only the Docker lab exists | none |
| The app on the server | Self-hosted Flagsmith and the public board running for judges. | none | compose files only | MISSING as a running thing; CODE ONLY as files | none |

## Spec items that are not built

| Spec item | State | What is missing |
|---|---|---|
| The fleet of VPS hosts in several regions (item 6) | PARTIAL | No real host. Only 4 lab containers on one machine. |
| The app on the server: self-hosted Flagsmith plus a public board (item 12) | MISSING | Nothing deployed; the compose file has never been started and the board image never built. |
| Real-attacker results | MISSING | None exist. They need public hosts and at least 24 hours of exposure before reading. |
| A computed A/A result before the verdict (item 7) | PARTIAL | No A/A inference has been computed; in the one captured A/A report the control arm (47) is under the 50-identity floor and both arms are under 5 returns. |
| /24 result beside the per-IP one (item 10) | PARTIAL | Code exists; the lab run had 24 identities. |
| Results board as designed (item 9) | PARTIAL | Plain tables only; the design brief's "The Comparator" page is not built; no public URL. |
| `pip install bantime` (item 11) | PARTIAL | Not published. |
| Compose tested on a clean host (item 11) | MISSING | Never started. |
| `bantime ship` as a commit (item 8) | PARTIAL | Commit only with `/etc/fail2ban/.git`; not with etckeeper; `bantime.toml` not committed; flag read never run. |
| Staged rollout through `production-servers` (item 5) | PARTIAL | Segment created, never exercised, and it matches every default host. |
| Python fail2ban action `action.d/flagsmith_experiment.py` with remote evaluation (item 1) | Replaced by design | Built as a command action with local evaluation instead (see `Decision.md`). |
| Flag named `ssh_offender_policy` | Renamed | Built as `bantime_ssh_offender_policy`. |
| SRM warning on the board | MISSING | `srm_p_value` is always null for API-created experiments, so nothing can be shown. |
| Purge of identities in Flagsmith | MISSING | Manual only, after the run. |
| Day-one arrival-rate check on a fresh host | MISSING | Not measured. |
| Demo video | MISSING | Slot only. |
