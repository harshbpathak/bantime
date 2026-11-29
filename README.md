# Which ban actually makes SSH bots go away?

Every server with a public IP gets brute-forced over SSH, and most owners answer with
fail2ban, which ships `bantime = 10m`. Guides say to raise it to an hour or a day, or to swap
the ban for a tarpit that holds the bot's connection open. Nobody we could find had measured
which of these makes a bot stop coming back. Bantime is the app that measures it: it runs on
the protected server itself, as a fail2ban plug-in that hands every new offender to a
Flagsmith experiment. Flagsmith picks one of three responses for that attacker, Bantime
records whether the attacker comes back, and Flagsmith's results page says which response
works. When a person rolls the winner out on the same flag, `bantime ship` writes it into the
server's fail2ban config as a reviewable diff. The server is the app, the attackers are its
traffic, and the config change is what ships.

| Arm | What the attacker's address gets |
|---|---|
| `ban_10m` (control) | fail2ban's stock 10-minute ban (`{"mode": "ban", "seconds": 600}`) |
| `ban_24h` | a 24-hour ban (`{"mode": "ban", "seconds": 86400}`) |
| `tarpit` | 24 hours in an endless SSH banner that never finishes, endlessh style (`{"mode": "tarpit", "seconds": 86400}`) |

Status in one line: the code and its unit tests are complete for one host and the lab; no real
server has run it yet, so there are no real-attacker results. See
[State of the project](#state-of-the-project-and-handover).

## How it works

```mermaid
flowchart LR
  bot([attacker]) -->|SYN to :22| knock
  subgraph host[each protected host]
    knock[nft bt_knock, prio -160<br/>copies every new attempt to NFLOG] --> filt[nft bt_tarpit / bt_filter<br/>ban sets drop, tarpit set redirects]
    filt -->|allowed| sshd[sshd]
    filt -->|redirect :22 to :2222| tarpit[tarpit listener]
    sshd -->|auth.log or journal| f2b[fail2ban sshd jail<br/>5 failures in 10 min]
    f2b -->|bantime hook ban ip| hook[ban hook]
    hook -->|Unix socket| watch[watcher<br/>warm SDK client]
    watch -->|decide| nftset[nft set element<br/>with its own timeout]
    knock -->|NFLOG group 7| watch
    sshd -->|failed passwords| watch
    watch --> db[(state.db<br/>hashes only)]
  end
  watch -->|get_experiment_flag ip:hash<br/>local evaluation| fs[(Flagsmith<br/>flags, segments,<br/>experiments, metrics)]
  watch -->|knock, guess, returned| fs
  watch -->|polls kill switch| fs
  fs -->|results endpoint| out[bantime report<br/>and the board]
  fs -->|rolled-out value| ship[bantime ship<br/>jail.d/bantime.local diff]
```

1. fail2ban spots the offender as usual (5 failed logins in 10 minutes) and runs
   `bantime hook ban <ip>`.
2. The hook passes the address to the long-running watcher over `/run/bantime/hook.sock`. If
   the watcher is not running, the hook does the same work in-process.
3. The address becomes a salted hash, `ip:<32 hex>`, and the SDK's
   `get_experiment_flag("bantime_ssh_offender_policy", identifier=...)` assigns the arm and
   records the exposure. The SDK runs in local evaluation mode with the server-side key: the
   decision is made in-process from Flagsmith's environment document, refreshed every 10
   seconds, so the ban path never waits on the network. The flag value is a small JSON
   policy.
4. The policy becomes an nftables set element with its own timeout, so the kernel lifts the
   ban on time even if every Bantime process stops. fail2ban's own unban action is empty.
5. A knock rule at priority -160 copies every new SSH attempt to NFLOG before any ban or
   redirect runs. The watcher reads it, so an attempt counts wherever it lands: at sshd,
   dropped by a ban, or held by the tarpit.
6. The watcher sends three events: `knock` for each new attempt after exposure, `guess` for
   each failed password after exposure, and `returned` once, for the first attempt 24 hours
   or more after first exposure. Flagsmith metrics have no time window, so the 24-hour rule is
   enforced on the host before the event is sent.
7. Flagsmith computes lift, interval and chance to win. `bantime report` and the board copy
   those numbers; nothing in this repo computes statistics.

## Quick start: the lab

The lab runs on one machine with Docker. It is a simulation, and everything it prints is
labelled that way. You get four Debian containers with real `sshd`, `fail2ban`, `nftables` and
`rsyslog`, each set up by `bantime init`:

| Container | Flag | Notes |
|---|---|---|
| `edge-1` | main | host group `production` |
| `edge-2` | main | host group `staging` |
| `edge-aa` | A/A | namespace `aa` |
| `edge-net` | /24 | `unit = net24` |

Scripted bots attack from 285 addresses per wave: one-shot scanners (150 /24s), returners
(30 /24s x 3, back every 8 lab hours) and slow workers (15 /24s x 3), plus a trusted admin who
mistypes a password. The bots do not react to their arm. Time is compressed by
`time_scale = 360`, so one real hour is 10 seconds and the 24-hour window is 240 seconds.

You need Docker, [uv](https://docs.astral.sh/uv/), a self-hosted Flagsmith with
Experimentation turned on at `http://localhost:8000`, and an organisation API key for it. The
board container reaches Flagsmith at `host.docker.internal:8000`. Memory: 256 MB per server,
384 MB per bot container, 128 MB for the board.

```sh
uv sync
export BANTIME_ADMIN_KEY=<organisation API key>      # PowerShell: $env:BANTIME_ADMIN_KEY = "..."
uv run python lab/run.py demo                         # fresh experiments, 4 servers, 2 bot waves, report
uv run python lab/run.py failsafe                     # Flagsmith down, trusted network, tarpit cap
uv run python lab/run.py killswitch on|off|status
uv run python lab/run.py ship --variant ban_24h       # complete the main experiment, ship on edge-1
uv run python lab/run.py status
uv run python lab/run.py down
```

The single steps are `up`, `attack [--wave N]` and `report [--no-refresh] [--update-readme]`.
Options: `--flagsmith URL`, `--admin-key`, `--time-scale` (`BT_TIME_SCALE`, 360),
`--attack-seconds` (`BT_ATTACK_SECONDS`, 480), `--waves 2`, `--variant`, `--no-refresh`,
`--update-readme`. `BT_BOT_CONCURRENCY` sets scanner concurrency (12). Each run writes
`lab/hosts.env` and `lab/.env`, which hold keys and the lab salt; keep them private.

The board is at <http://localhost:8150> while the lab is up. The lab integration tests run with
the lab up: `BANTIME_LAB=1 uv run pytest -m lab` (they also need `BANTIME_ADMIN_KEY` for the
kill-switch test).

`deploy/flagsmith/docker-compose.yml` is written to bring up such a Flagsmith, but it has never
been started; treat it as untested.

## Quick start: a real server

You need Debian 12 or Ubuntu 22.04+, Python 3.11+, sshd on port 22, `fail2ban`, `nftables`,
console access from your provider's panel (in case a rule locks you out), and a Flagsmith with
Experimentation that the host can reach. Read your provider's acceptable-use terms on tarpits
first; `docs/DEPLOY.md` section 1 has the procedure.

On your laptop, create the fleet salt and everything in Flagsmith:

```sh
uv sync
export BANTIME_FLAGSMITH_URL=https://flags.example.com
export BANTIME_ADMIN_KEY=<organisation API key>
uv run python -c "from bantime.identity import write_salt; write_salt('fleet.salt')"
uv run bantime setup --trusted <your home or office IP>/32 \
    --salt-file fleet.salt --write-json bantime-keys.json
```

`fleet.salt` is identical on every host and never goes to Flagsmith. `bantime-keys.json` holds
the server-side key. Keep both private.

On each host, keeping the provider console open:

```sh
PKG="git+<repository URL>"    # bantime is not on PyPI yet
sudo apt install -y fail2ban nftables python3-venv git
sudo python3 -m venv /opt/bantime && sudo /opt/bantime/bin/pip install "$PKG"
sudo ln -s /opt/bantime/bin/bantime /usr/local/bin/bantime
sudo install -d -m 700 /etc/bantime
sudo install -m 600 fleet.salt /etc/bantime/salt     # copied over scp; init keeps an existing salt
sudo git -C /etc/fail2ban init                       # optional: lets `bantime ship` commit (see below)
sudo bantime init --flagsmith-url https://flags.example.com \
    --env-key <server-side key from bantime-keys.json> \
    --trusted <your home or office IP>/32
sudo bantime doctor
```

`init` adds the address you are connected from to the trusted list and prints it; check it.
For the A/A host add `--flag bantime_ssh_offender_policy_aa --namespace aa`; for the /24 host
add `--flag bantime_ssh_offender_policy_net24 --unit net24`. When every host passes
`doctor`, start the experiments with `uv run bantime setup --start --trusted <same list>
--salt-file fleet.salt`.

`docs/DEPLOY.md` has the full fleet sequence. Where it and this README disagree, this README
matches the code:

- Flagsmith down: a host that has already loaded the environment document keeps deciding and
  enrolling from it. Only a host that never loaded one falls back to the stock ban for
  everyone. While Flagsmith is down, exposures and events can be lost, so a host can apply a
  treatment that Flagsmith never records.
- `bantime ship` commits only when `/etc/fail2ban/.git` exists. etckeeper keeps its
  repository in `/etc/.git`, so with etckeeper alone nothing is committed. The
  `/etc/bantime/bantime.toml` change is written but never committed.
- Passing the salt as `--salt "$(cat fleet.salt)"` puts it in the process list. Copy the file
  to `/etc/bantime/salt` instead, as above.
- The PyPI name `bantime` was free when last checked, but the package is not published.

## CLI reference

`bantime [--version] [--config CONFIG] <command>`. `--config` defaults to `$BANTIME_CONFIG` or
`/etc/bantime/bantime.toml`. `--version` prints `bantime 0.1.0`.

### Host commands

| Command | What it does | Options (defaults) |
|---|---|---|
| `init` | Writes config, salt, nft file, fail2ban action, jail and `fail2ban.d`, three systemd units; trusts `$SSH_CLIENT`/`$SSH_CONNECTION`; on a real host loads nft, enables the units and restarts fail2ban. Needs `--root` on non-POSIX systems. | `--flagsmith-url` (required, `/api/v1/` appended), `--env-key` (required, server-side), `--flag bantime_ssh_offender_policy`, `--unit ip` (`ip` or `net24`), `--namespace ""`, `--host-group production`, `--trusted CIDR` (repeatable), `--salt` (generated if absent; an existing salt file is kept), `--auth-log` (auto: `/var/log/auth.log`, `/var/log/secure`, else `journal`), `--kernel-log FILE` (knocks from the kernel log instead of NFLOG), `--time-scale 1.0` (lab only), `--tarpit-delay 10.0`, `--request-timeout 5.0`, `--stats-bind 127.0.0.1:9922`, `--root DIR` (render only), `--no-systemd`, `--no-trust-ssh-client` |
| `hook ban\|unban <ip>` | Called by fail2ban. `ban` tries the watcher socket, else decides in-process; prints one JSON line with hashes only. `unban` does nothing. | `--jail sshd` (accepted, unused), `--in-process` |
| `tarpit` | Runs the tarpit listener (`[tarpit]` config). | none |
| `watch` | Runs the recorder, kill-switch poll, status endpoint and hook socket. | none |
| `firewall apply\|remove\|show` | Loads the `inet bantime` table (keeping live bans), deletes it, or prints it. | none |
| `release <ip>` | Removes one address from the ban and tarpit sets. | none |
| `status` | Arms, events sent and dropped, tarpit sockets, kill switch, from the watcher's status file; a config-only view when the watcher is not running. | `--json` |
| `independence` | How many exposed identities share a /24, from `state.db`. | `--json` |
| `doctor` | Checks config, salt, SSH-client trust, the nft table, the fail2ban jail action, the tarpit port, watcher freshness, Flagsmith reachability and flag value, and the kill switch; exit 1 on any failure. | none |
| `ship` | Mirrors the value the flag now serves (or `--policy`) into `jail.d/bantime.local` and `bantime.toml`, prints the diff, commits if `/etc/fail2ban/.git` exists, reloads the sshd jail. Refuses while this host's probe identity is still in a running experiment or the flag is disabled. | `--fixed` (stop asking Flagsmith), `--policy JSON`, `--no-commit`, `--no-reload` |

### Owner commands (organisation API key)

Shared options: `--flagsmith-url` (`$BANTIME_FLAGSMITH_URL` or `http://localhost:8000`),
`--api-key` (`$BANTIME_ADMIN_KEY`), `--project` (`$BANTIME_PROJECT` or `bantime`),
`--environment` (`$BANTIME_ENVIRONMENT` or `Production`).

| Command | What it does | Options (defaults) |
|---|---|---|
| `setup` | Creates or finds everything in [Flagsmith setup](#flagsmith-setup); optionally starts the experiments; prints the host `init` line. Safe to re-run. | `--trusted CIDR` (repeatable, needs `--salt-file`), `--salt-file`, `--start`, `--label` (experiment name suffix), `--only main\|aa\|net24` (repeatable, default all), `--write-json FILE` (keys and ids; private) |
| `report` | Fetches results from Flagsmith, writes `report.md` and `report.json`, optionally replaces the README results block. | `--refresh`, `--wait 90`, `--label "live traffic"`, `--note`, `--hosts URL` (repeatable), `--hosts-file`, `--out .run/report`, `--update-readme PATH`, `--block results-live\|results-lab` (default `results-lab` when the label contains "lab") |
| `aa` | Prints the A/A experiment and its status line. | `--refresh` |
| `killswitch on\|off\|status` | Sets or reads `bantime_kill_switch` for the environment. | none |
| `board` | Serves the results board. | `--hosts URL` (repeatable), `--label live`, `--note`, `--refresh-every 0` (minimum 300 s when set), `--port 8150`, `--bind 0.0.0.0` |

## Configuration

`/etc/bantime/bantime.toml` (mode 0600), written by `init`. `BANTIME_ENV_KEY` and
`BANTIME_FLAGSMITH_URL` override it on load.

| Section | Key | Default | Meaning |
|---|---|---|---|
| `flagsmith` | `api_url` | from `--flagsmith-url` | Flagsmith API base |
| | `environment_key` | `""` | server-side key |
| | `request_timeout` | 5.0 | SDK timeout; the local-mode document fetch uses max(30, this) |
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

Fixed in the rendered jail: `maxretry = 5`, `findtime = 10m`, `action = bantime`. The systemd
units are `bantime-firewall` (oneshot, before fail2ban), `bantime-tarpit` (MemoryMax 256M,
LimitNOFILE 8192, ProtectSystem=strict) and `bantime-watch` (MemoryMax 256M).

## Flagsmith setup

`bantime setup` builds all of this through the Admin API, from an empty project. Hosts hold
only the server-side environment key; owner commands, the board and the lab runner use an
organisation API key.

### Flags and variations

| Flag | Type | Control | Variations (weight) |
|---|---|---|---|
| `bantime_ssh_offender_policy` | multivariate | `{"mode": "ban", "seconds": 600}` | `ban_24h` `{"mode": "ban", "seconds": 86400}` (33.33), `tarpit` `{"mode": "tarpit", "seconds": 86400}` (33.33) |
| `bantime_ssh_offender_policy_aa` | multivariate | same 600 s ban | `ban_10m_b`, the same 600 s ban (50.0) |
| `bantime_ssh_offender_policy_net24` | multivariate | same as main | same as main; hosts use `unit = net24` |
| `bantime_kill_switch` | standard | disabled | none |

### Metrics

| Metric | Aggregation | Direction | Event |
|---|---|---|---|
| `bantime_returned` | Occurrence | lower is better | `returned`, attached first, so it is the primary |
| `bantime_knocks` | Count | lower is better | `knock` |
| `bantime_guesses` | Count | lower is better | `guess` |

### Segments and overrides

| Segment | Rule | Used for |
|---|---|---|
| `trusted-networks` | trait `bt_net_plain` IN the hashed trusted /24s (20 per condition), or `bt_trusted == true` | an `{"mode": "allow"}` override on each policy flag, priority 0, created before the experiments start. Flagsmith writes an experiment's rollout override after existing overrides, so a trusted network is never banned and never enrolled. Ranges wider than /16 are refused; IPv6 trusted ranges are enforced on the host only. |
| `production-servers` | trait `bt_host_group == production` | a staged override of the winner before Complete (not exercised yet) |

### Experiments

One per policy flag, named `bantime main|aa|net24` plus an optional `--label`, each with a
written hypothesis, all three metrics with expected direction "decrease", 100 % rollout, and
no audience segment. They start only with `setup --start`. Exposure happens on the first
ban, through `get_experiment_flag`. Results are read from the experiment's results and
exposures endpoints, after a refresh request.

Shipping is Flagsmith's Complete action, which rolls the chosen arm out on the same flag.
`bantime ship` then mirrors what the flag serves into each host's fail2ban config.

### Keys

| Key | Who holds it | Used for |
|---|---|---|
| organisation API key | the owner's laptop, the board, the lab runner | Admin API: setup, report, aa, killswitch, board |
| server-side environment key (`ser.`) | every host | local evaluation, exposures, custom events, kill-switch read |
| client environment key | nobody | created with the environment and written by `--write-json`; no Bantime process uses it |

`setup` also creates a warehouse connection on Flagsmith's own Postgres if none exists. The
deploy compose runs Flagsmith 2.295.2 self-hosted with Experimentation, Postgres and the task
processor.

## Results

### Real attackers

<!-- bantime:results-live:start -->
_No real-attacker results yet. They come from public hosts running Bantime; only attackers
first exposed at least 24 hours before the read can count as `returned`. This block is
regenerated from Flagsmith by `bantime report --refresh --update-readme README.md`._
<!-- bantime:results-live:end -->

### Lab simulation

Scripted bots in Docker on one machine, with time compressed so one real hour is 10 seconds.
These numbers show that the pipeline ran end to end against Flagsmith once. They say nothing
about how real attackers behave.

<!-- bantime:results-lab:start -->

**Data source: lab simulation, lab run 11** (`.run/lab/report.log`, `.run/lab/report/report.json`).
Identity and `returned` counts below were copied from Flagsmith's experiment results by
`bantime report`. The knock and guess numbers from that run are left out: duplicate event rows
inflated them (see [Limitations](#honest-limitations)). Identities and the Occurrence metric
are counted once per identity by Flagsmith, so they should be unaffected, but that is a
reading of how Flagsmith counts, not something this run checked.

| Experiment | Arm | Identities | `returned` | Flagsmith inference |
|---|---|---:|---:|---|
| main (unit: one IP) | ban_10m (control) | 115 | 2.6 % (3/115) | collecting data |
| | ban_24h | 124 | 1.6 % (2/124) | collecting data |
| | tarpit | 113 | 0.0 % (0/113) | collecting data |
| A/A | ban_10m (A, control) | 47 | 4.3 % (2/47) | collecting data |
| | ban_10m (B) | 58 | 5.2 % (3/58) | collecting data |
| /24 (unit: one /24) | ban_10m (control) | 8 | 87.5 % (7/8) | collecting data |
| | ban_24h | 7 | 71.4 % (5/7) | collecting data |
| | tarpit | 9 | 88.9 % (8/9) | collecting data |

Flagsmith computed no inference for `returned` in any arm. The main and A/A arms have fewer than
5 returns (the Occurrence floor, `MIN_CONVERSIONS` in `results.py`), the A/A control arm is also
under the 50-identity floor, and the /24 arms are far below it.

Host-side counts from the same report (from the hosts, not Flagsmith). `edge-1` is missing from
this capture, so the main experiment's 352 Flagsmith identities show here as `edge-2`'s 187.

| Host | Flag | Unit | Exposed identities | Distinct /24s | Largest /24 | Tarpit peak open sockets |
|---|---|---|---:|---:|---:|---:|
| `edge-2` (staging) | main | ip | 187 | 81 | 5 | 6 |
| `edge-aa` | A/A | ip | 105 | 48 | 5 | 0 |
| `edge-net` | /24 | net24 | 24 | 24 | 1 | 5 |

Running `lab/run.py demo --update-readme` or `report --update-readme` replaces this block with
a fresh generated report.

<!-- bantime:results-lab:end -->

## Use of Flagsmith

Flagsmith does the assignment, the measurement and the decision. Take it out and Bantime is a
fixed ban time with no answer; there is no other assignment or statistics code in the repo.

- A multivariate flag with keyed variations whose values are JSON policies the host applies.
- Experimentation end to end: exposure on the first ban through `get_experiment_flag`, an
  Occurrence primary metric, two Count secondary metrics, results with lift, interval and
  chance to win read from Flagsmith's results endpoint.
- Identities (salted hashes) and traits, a `trusted-networks` segment whose override outranks
  the experiment, and a `production-servers` segment for staging the rollout.
- An A/A experiment on its own flag and identity namespace, and a /24-keyed copy of the test on
  a third flag, because Flagsmith allows one active experiment per flag.
- A standard flag as a kill switch.
- Local evaluation with a server-side key, so the ban path costs no network round trip (0.4 ms
  local against 315 ms remote per call, measured on the shared lab Flagsmith).
- Shipping through Flagsmith's Complete action on the same flag, mirrored into fail2ban by
  `bantime ship`.
- A self-hosted Flagsmith with Experimentation and its own Postgres as the events store.
- Every object above is created by API in `bantime setup`.

## Impact

The question comes up every time someone sets up a VPS, and the usual answer is a guess.
Bantime turns it into a result measured on the attackers that actually reach your hosts, and
the result lands as a one-line change to `jail.d/bantime.local` that any fail2ban user can
read. The same package works on one hobby VPS or a small fleet sharing one Flagsmith.

It is meant to be left running on a real server, so the failure paths are part of the design;
see [Privacy and safety](#privacy-and-safety).

## Creativity

The units are attackers who arrive on their own, so nobody has to be recruited. Each address
can only be treated one way, and attackers differ a lot (one-shot scanners, returning
botnets, slow credential lists), so the comparison has to be randomised rather than a
before-and-after.

The primary metric is chosen so no arm can win by hiding returns. Counting knocks would
favour the tarpit by construction, because a held connection makes no new ones. Counting only
attempts that reach sshd would favour it too, because a tarpitted address never reaches sshd.
`returned` counts a new attempt anywhere, read from the packet log before any rule acts on it.

The A/A run and the /24 experiment are there to show how far to trust the main result.

## Demo video

_Slot for the demo video link. Not recorded yet._

## Privacy and safety

Attacker addresses are personal data under GDPR, so they never leave the host. Flagsmith sees
`ip:<hash>` and `net24:<hash>` identities: HMAC-SHA256 of the address with a fleet-wide secret
salt, cut to 128 bits. A plain hash of an IPv4 address could be reversed by trying every
address; without the salt this one cannot. Traits sent are the host group, the hashed /24 and
a first-exposure time.

On the host, raw addresses exist only where fail2ban, nftables and the system already keep
them: fail2ban's database (purged after 3 days through `dbpurgeage = 259200`), the nft sets
(each entry expires with its ban) and the sshd and fail2ban logs (your normal log rotation).
Bantime's state database, hook output, status endpoint, report and board hold hashes and counts
only. The state database is purged on the same 3-day retention. Flagsmith keeps the hashed
identities and events until you delete them; nothing purges them automatically, so delete the
project's identities after the run.

Safety on a live server:

- Flagsmith unreachable before a host has ever loaded the environment document, a flag error,
  an invalid or disabled flag, or an nft failure on a treatment: the stock 600-second ban,
  applied with nft alone, and nobody enrolled.
- Kill switch on (`bantime killswitch on` or the flag in Flagsmith): hosts pick it up within the
  10-second document refresh plus the 5-second poll. Tarpitted addresses move to the stock ban,
  longer bans are cut to 600 seconds, events stop and nobody is enrolled. The Flagsmith
  experiment itself keeps running and simply stops receiving data.
- Trusted networks, including the address you ran `init` from, are never banned and never
  enrolled. Each host checks its own list (fail2ban `ignoreip`, nft, the hook), which works with
  Flagsmith down; the segment override is the second line.
- Locked out anyway: `sudo bantime firewall remove` from the provider console removes every
  Bantime rule, `sudo bantime release <ip>` lifts one address, and bans expire on their own.
- The tarpit caps itself at 1024 open connections and 16 per source by default, lowered to fit
  the file-descriptor limit, and its unit runs with MemoryMax 256M.
- The board keeps its Flagsmith key server-side and sends a strict CSP; its JSON holds no key
  and no address.

Two caveats: the board is handed an organisation API key although it only reads, and the
watcher's status endpoint has no authentication (it binds to 127.0.0.1 by default and holds no
addresses).

## Honest limitations

Addresses are not independent. One botnet can rotate through many addresses, often in the same
/24, and the same bot can hit every host. Flagsmith's interval treats each identity as
independent, so it is narrower than it should be, and the engine has no clustered standard
errors. Bantime reports how many enrolled addresses share a /24 (`bantime independence`) and
runs the same comparison with one unit per /24 on its own flag. If the two disagree, trust the
/24 one.

The sample may be small. Flagsmith shows no inference until each arm has 50 identities, and the
answer can come out inconclusive. If it does, the results block will say so.

The 24-hour window costs a day. Only addresses first exposed at least 24 hours before the
result is read can count as `returned`, so the last day of a run adds exposures but no returns.

In local evaluation the hosts do not read traits back, so each host times the 24 hours from
when it first applied a policy to that address. An address that returns only to a host where
it never tripped the jail is counted only if that host's pending buffer (900 seconds) catches a
later exposure. Both effects make `returned` a little conservative, in every arm alike.

The tarpit arm lasts 24 hours, the same as the long ban, so the two differ only in holding the
connection versus dropping it. Change `seconds` in the flag value to test another length.

Count metrics were inflated in the lab. The Python SDK posts events with a fixed 3-second
timeout and re-sends a timed-out batch, and on a stalling server each attempt was stored, so
the lab run's knock and guess sums in Flagsmith came out many times larger than what the hosts
had sent. Bantime now sends `knock`, `guess` and `returned` itself (`events.py`): a 60-second
read timeout, a re-send only when the batch never reached the server, and a unique id on each
event. Dropped batches are counted on each host (`bantime status`). This sender is unit-tested,
but no captured Flagsmith report has been produced with it yet.

Known bugs and gaps, found in the code:

- `ship` writes the config to `/etc/bantime/bantime.toml` even when the host uses a custom
  `BANTIME_CONFIG`, and runs `git add -A` in `/etc/fail2ban`, so unrelated pending changes go
  into the same commit.
- The `trusted-networks` rule also matches a `bt_trusted` trait that no code sets.
- `production-servers` matches every host on the default group, so a "staged" override there
  covers the whole default fleet unless hosts get other groups.
- In local mode the hook re-sends `bt_first_<flag>` on every ban; harmless, but the trait means
  nothing in that mode.
- `hook --jail` is accepted and ignored.
- `findtime = 10m` is not scaled by `time_scale` (affects the lab only).
- `srm_p_value` is always null for API-created experiments, so no sample-ratio warning can be
  shown.
- The tarpit listens on `0.0.0.0:2222`; only the nft table stops direct connections, so if the
  table is removed while the tarpit runs, the port is open.
- `bantime init --help` shows the ellipsis in "ser.…" as a replacement character on the Windows
  console.
- The lab integration test `test_real_fail2ban_trip_enrols_and_applies_policy` checks for the
  wrong bot address, so its privacy assertion is weak.

## Testing

```sh
uv run pytest -q
```

Result of the last full run: `87 passed, 6 skipped in 1.79s` (93 tests collected). The project
sets `addopts = "-q"`, so `pytest -q` prints only dots; plain `uv run pytest` prints that
summary line.

| File | Tests |
|---|---:|
| `tests/test_events.py` | 6 |
| `tests/test_hook.py` | 17 |
| `tests/test_identity_policy.py` | 20 |
| `tests/test_install_report.py` | 11 |
| `tests/test_lab_integration.py` | 6 (skipped without the lab) |
| `tests/test_outcomes.py` | 7 |
| `tests/test_parsing_nft.py` | 13 |
| `tests/test_tarpit.py` | 3 |
| `tests/test_watcher.py` | 10 |

The six skipped tests need the Docker lab and Flagsmith: `BANTIME_LAB=1 uv run pytest -m lab`.
There are no unit tests for the SDK gateway, the Admin API client, `setup`, the board,
`doctor`, the watcher threads, the NFLOG socket, the state purge or CLI dispatch.

## Project layout

```
src/bantime/
  cli.py            argparse CLI, 15 commands
  config.py         host config, TOML, trusted checks, time scale
  identity.py       salt, HMAC identities (ip:, net24:)
  policy.py         flag values and the three arms
  gateway.py        Flagsmith SDK wrapper (local or remote evaluation)
  events.py         at-most-once sender for knock / guess / returned
  hook.py           ban decision chain
  nft.py            the inet bantime table, sets, kill-switch revert
  nflog.py          netlink NFLOG reader
  logparse.py       sshd and kernel log parsing
  outcomes.py       knock / guess / returned rules, dedupe, pending buffer
  watcher.py        bantime watch: threads, status endpoint, hook socket
  state.py          per-host SQLite, hashes only
  tarpit.py         endlessh-style listener with caps
  board_data.py     host status JSON
  admin.py          Flagsmith Admin API client
  provision.py      bantime setup
  results.py        reshapes Flagsmith results, no statistics
  report.py         report markdown and README blocks
  ship.py           bantime ship
  install.py        bantime init
  doctor.py         bantime doctor
  board.py          results board server
  board_static/     board page, script and styles
  ui.py             terminal output
lab/                Docker lab: server image, attacker bots, compose file, run.py
deploy/flagsmith/   self-hosted Flagsmith compose, Caddy TLS, .env.example
deploy/board/       board Dockerfile
docs/DEPLOY.md      running it on real servers
tests/              unit tests and the lab integration tests
```

## State of the project and handover

Built and unit-tested: the ban hook, identities, nft enforcement, the event rules and sender,
the tarpit, the safety paths, `init`, report shaping and the `ship` diff. Ran in the lab: one
full report from Flagsmith (lab run 11); a later run (lab run 12) completed both attack waves
but its report step failed when Flagsmith refused the connection. Not done: a real fleet, a
deployed Flagsmith and public board, real-attacker results, a computed A/A result, the
published package, the designed board and the demo video.

Before sharing the folder, rotate the organisation API key used in the lab and do not copy
`.run/`, `lab/.env` or `lab/hosts.env`: they hold keys and the lab salt in plain text. Read the
hackathon's own rules on disclosures before submitting.

The handover documents:

- [Features.md](Features.md): every feature with its entry point, files, status and Flagsmith features, and the spec items not built.
- [Decision.md](Decision.md): the architectural decisions and why.
- [Flow.md](Flow.md): how a ban, an event and a result move through the system.
- `docs/DEPLOY.md`: running it on real servers.

## License

MIT
