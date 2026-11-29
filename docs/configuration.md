# Configuration

The host configuration file and what each key does, moved here from the [README](../README.md).

`/etc/bantime/bantime.toml` (mode 0600), written by `init`. `BANTIME_ENV_KEY` and
`BANTIME_FLAGSMITH_URL` override it on load.

| Section | Key | Default | Meaning |
|---|---|---|---|
| `flagsmith` | `api_url` | from `--flagsmith-url` | Flagsmith API base |
| | `environment_key` | `""` | server-side key |
| | `request_timeout` | 5.0 | SDK timeout; in local mode the first document fetch (which the in-process hook waits on) uses this, later background refreshes use max(30, this) |
| | `local_evaluation` | true | takes effect only with a `ser.` key |
| | `environment_refresh` | 10.0 | document refresh, seconds |
| | `events_url` | `""` | empty derives `<host>/api/` from `api_url` |
| `experiment` | `flag` | `bantime_ssh_offender_policy` | |
| | `unit` | `ip` | `ip` or `net24` |
| | `namespace` | `""` | identity prefix (`aa` on the A/A host) |
| | `kill_switch_flag` | `bantime_kill_switch` | |
| | `host_group` | `production` | sent as trait `bt_host_group` |
| | `return_window` | 86400 | real seconds, divided by `time_scale` |
| | `mode` | `experiment` | `fixed` after `ship --fixed` |
| | `fixed_policy` | `""` | policy JSON for fixed mode |
| `policy` | `default_seconds` | 600 | stock ban for fallback and kill switch; shipping a ban winner overwrites it |
| | `time_scale` | 1.0 | lab only |
| | `min_seconds` | 1.0 | floor after scaling |
| `tarpit` | `port` / `bind` | 2222 / `0.0.0.0` | |
| | `max_clients` / `max_per_source` | 1024 / 16 | total cap is lowered to fit RLIMIT_NOFILE |
| | `delay` / `line_max` | 10.0 / 32 | |
| `watcher` | `nflog_group` | 7 | |
| | `auth_log` | auto-detected | file path or `journal` |
| | `kernel_log` | `""` | non-empty switches knocks to kernel-log parsing |
| | `dedupe_seconds` / `pending_seconds` | 180.0 / 900.0 | |
| | `killswitch_poll` | 5.0 | |
| | `status_file` | `/run/bantime/agent.json` | `tarpit.json` sits beside it |
| | `stats_bind` | `127.0.0.1:9922` | empty disables |
| | `max_buffered_events` | 50000 | |
| | `hook_socket` | `/run/bantime/hook.sock` | mode 0600 |
| `privacy` | `salt_file` / `state_db` | `/etc/bantime/salt` / `/var/lib/bantime/state.db` | |
| | `retention` | 259200 | 3 days; state purge and fail2ban `dbpurgeage` |
| `trusted` | `networks` | `127.0.0.0/8`, `::1/128`, plus `--trusted` and the SSH client | never banned, never enrolled, not logged |
| `ssh` | `port` | 22 | |

Fixed in the rendered jail: `maxretry = 5`, `findtime = 10m`, `action = bantime`. In the lab
(`time_scale` other than 1) `findtime` is scaled too, with a floor of 30 seconds
(`LAB_FINDTIME_FLOOR` in `install.py`), because the bots' password bursts are not time-scaled. The systemd
units are `bantime-firewall` (oneshot, before fail2ban), `bantime-tarpit` (MemoryMax 256M,
LimitNOFILE 8192, ProtectSystem=strict) and `bantime-watch` (MemoryMax 256M).
