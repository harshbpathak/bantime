# Which ban actually makes SSH bots go away?

Bantime is a fail2ban plug-in that lets a Flagsmith experiment choose how each new SSH
offender is punished, measures whether that attacker comes back, and ships the arm you roll
out in Flagsmith into fail2ban's config as a reviewable diff.

**Demo video:** [youtu.be/vsg8wLx0Trc](https://youtu.be/vsg8wLx0Trc) (3:15, every result labelled LAB SIMULATION)

**Live board:** [harshbpathak.github.io/bantime](https://harshbpathak.github.io/bantime/) (lab run 12 snapshot, labelled LAB SIMULATION)

All results below come from a Docker lab with scripted bots and compressed time. This entry ran
no public hosts, so there are no real-attacker numbers yet.

## The instrument works: planted positive control

Before this run, a prediction and a fixed decision rule were committed and tagged:
[`prereg/planted.md`](prereg/planted.md), tag `prereg-planted` (commit `69741f2`; the tag
message holds the file's SHA-256, `433fa856…3697`). Then reactive bots, built to give up after a
long ban or a tarpit hang and to keep returning after a 10-minute ban (20 % of them stubborn),
attacked two hosts on their own Flagsmith environment. Flagsmith's results:

<!-- bantime:planted:start -->
**PLANTED, LAB SIMULATION.** `returned` (Occurrence, primary; lower is better), Flagsmith
experiment "bantime main planted run 1", results as of 2026-11-29 13:20 UTC.

| Arm | Identities | Returned | Lift vs control | 95 % interval | Chance to win |
|---|---:|---:|---:|---|---:|
| ban_10m (control) | 113 | 113 (100 %) | baseline | baseline | baseline |
| ban_24h | 119 | 32 (26.9 %) | −0.731 | −0.811 to −0.651 | 1.0 |
| tarpit | 88 | 21 (23.9 %) | −0.761 | −0.851 to −0.672 | 1.0 |

**Verdict under the pre-registered rule: detected.** For both treatment arms, Flagsmith's 95 %
interval lies entirely on the side of fewer returns, and both arms land near the predicted 20 %
stubborn floor. Lifts and intervals are rounded to three places here; Flagsmith's unrounded values
are in [`examples/lab-run-12/planted/`](examples/lab-run-12/planted/).
<!-- bantime:planted:end -->

## The main lab run: no difference, as expected

The main experiment's bots are scripted and do not react to how they are treated, so a correct
instrument should find no difference in `returned`. Flagsmith found none. LAB SIMULATION, lab
run 12 (Flagsmith: "bantime main lab run 2"):

| Experiment | Arm | Returned / identities | Lift | 95 % interval | Chance to win |
|---|---|---:|---:|---|---:|
| main | ban_10m (control) | 65 / 100 | baseline | baseline | baseline |
| | ban_24h | 58 / 93 | −0.041 | −0.247 to +0.165 | 0.65 |
| | tarpit | 63 / 96 | +0.010 | −0.197 to +0.217 | 0.46 |
| A/A | ban_10m (A, control) | 91 / 100 | baseline | baseline | baseline |
| | ban_10m (B) | 90 / 106 | −0.067 | −0.162 to +0.028 | 0.92 |
| /24 | 3 arms | 13 / 13, 14 / 14, 14 / 14 | Flagsmith returned null. | | |

The A/A interval includes zero, as it should for two identical arms. The knock and guess counts
fall sharply under `ban_24h` and `tarpit`, but a blocked or held address cannot knock or guess,
so those secondaries favour the treatments by construction and are not the result. Event counts
reconcile exactly: in every experiment, Flagsmith's sums equal what the hosts delivered. About 3 %
of queued events (215 of 7,013 in the main experiment) were dropped by the hosts' at-most-once
sender after a send with no confirmed reply. They are never re-sent, so Flagsmith's counts can
only be slightly low, never inflated. Full tables are under [Results](#results).

With about 96 attackers per arm, this run could only have detected a drop of about 23
percentage points. A real answer needs about 455 per arm for a 10-point drop:
[what it takes, and how many servers together can get there](#what-it-takes-to-get-the-answer).

## What ships: one reviewable line in fail2ban's config

When a person rolls an arm out in Flagsmith, `bantime ship` writes it into the sshd jail and
commits it in `/etc/fail2ban` (or etckeeper's `/etc/.git`). This is the real diff from lab run
12 on `edge-1` (commit `b961dd4`), where `ban_24h` was rolled out to demonstrate the path, not
because it won:

```diff
--- a/etc/fail2ban/jail.d/bantime.local
+++ b/etc/fail2ban/jail.d/bantime.local
@@ -1,4 +1,5 @@
 # sshd jail written by `bantime init`. Re-run `bantime init` or `bantime ship` to change it.
+# shipped: ban_24h {"mode": "ban", "seconds": 86400} from flag bantime_ssh_offender_policy
 # LAB: durations divided by time_scale = 360
 [sshd]
 enabled  = true
@@ -7,6 +8,6 @@
 logpath  = /var/log/auth.log
 maxretry = 5
 findtime = 30
-bantime  = 2
+bantime  = 240
 action   = bantime
```

The lab divides every duration by its time scale (360), so 600 s and 86,400 s appear as 2 and
240. On a real host the time scale is 1 and the change is `bantime  = 600` to `bantime  = 86400`.
The full transcript is in
[`examples/lab-run-12/transcripts/ship.txt`](examples/lab-run-12/transcripts/ship.txt).

## Run it

On a Debian or Ubuntu server, one line installs Bantime and everything it needs:

```sh
curl -fsSL https://raw.githubusercontent.com/harshbpathak/bantime/main/scripts/install.sh | sudo sh
```

It took 58 seconds in a clean Debian 12 container, including the apt packages and the pip
install from GitHub. It stops before `bantime init` and prints the next commands; it never
asks for keys. Then follow [Quick start: a real server](#quick-start-a-real-server).

To look at the results without a server: no Docker and no Flagsmith key needed: the results board on the recorded lab run 12 figures
(labelled LAB SIMULATION throughout; files in `examples/lab-run-12/`).

```sh
uv sync
uv run bantime board --snapshot examples/lab-run-12/board.json --bind 127.0.0.1
# open http://127.0.0.1:8150/  (add ?film for the large-type recording view)
```

The full lab (Docker, uv, a self-hosted Flagsmith with Experimentation and an organisation API
key in `BANTIME_ADMIN_KEY`): `uv run python lab/run.py demo`, see
[Quick start: the lab](#quick-start-the-lab). Without Flagsmith, `uv run pytest` runs the unit suite.

## Track 01 at a glance

| Track 01 asks for | Bantime |
|---|---|
| A hypothesis | Pre-registered in the Flagsmith experiment before Start: a 24-hour ban or an endless tarpit lowers the share of attackers that come back more than 24 hours later, compared with the stock 10-minute ban ([Pre-registered](#pre-registered)) |
| Versions behind a flag | One multivariate flag, `bantime_ssh_offender_policy`, with three JSON policies: `ban_10m` (control), `ban_24h`, `tarpit` |
| A metric from real events | `returned` (Occurrence, primary), from the NFLOG knock every new SSH attempt produces before any ban acts; `knock` and `guess` (Count) as secondaries |
| Results you can explain | Lift, interval and chance to win computed by Flagsmith and copied as is; an A/A experiment and a one-unit-per-/24 copy as checks on the instrument; a planted positive control with a prediction tagged in git before the run; where Flagsmith computes nothing, the report and board say so |

![The Bantime results board on the lab run 12 snapshot, every block labelled LAB SIMULATION](docs/img/board-light.png)

## The question

Every server with a public IP gets brute-forced over SSH, and most owners answer with
fail2ban ([19.1k GitHub stars](https://github.com/fail2ban/fail2ban)). Its own config shows the
open question. The default every jail inherits is a 10-minute ban
([`jail.conf` line 103](https://github.com/fail2ban/fail2ban/blob/e5fdceffae601359bf6aec9e005c18968b9e3acb/config/jail.conf#L103),
`bantime  = 10m`), yet the same file's `recidive` jail, for addresses that keep coming back,
bans for a week
([line 820](https://github.com/fail2ban/fail2ban/blob/e5fdceffae601359bf6aec9e005c18968b9e3acb/config/jail.conf#L820),
`bantime  = 1w`). fail2ban itself expects longer bans to matter, and still ships ten minutes.

Setup guides disagree:

- [Linode / Akamai](https://www.akamai.com/cloud/guides/how-to-use-fail2ban-for-ssh-brute-force-protection/)
  sets `bantime = 3600` for sshd: a flat hour.
- [Hostinger](https://www.hostinger.com/tutorials/fail2ban-configuration/) sets `bantime = 3600`
  with `bantime.increment = true`, so each repeat ban doubles.
- [OneUptime](https://oneuptime.com/blog/post/2026-01-24-fail2ban-intrusion-prevention/view)
  configures `bantime = 1h` doubling up to `1w`, and in its own best-practices section starts
  at `bantime = 10m`.

Others swap the ban for a tarpit that holds the bot's connection open, like
[endlessh](https://github.com/skeeto/endlessh) (8.6k stars), which Bantime's third arm copies.
Stars were counted on 29 November 2026. Nobody we could find had measured which of these makes
a bot stop coming back. Bantime is the app that measures it: it runs on
the protected server itself, as a fail2ban plug-in that hands every new offender to a
Flagsmith experiment. Flagsmith picks one of three responses for that attacker, Bantime
records whether the attacker comes back, and Flagsmith's results page says which response
works. When a person rolls the chosen arm out on the same flag, `bantime ship` writes it into the
server's fail2ban config as a reviewable diff. The server is the app, the attackers are its
traffic, and the config change is what ships.

| Arm | What the attacker's address gets |
|---|---|
| `ban_10m` (control) | fail2ban's stock 10-minute ban (`{"mode": "ban", "seconds": 600}`) |
| `ban_24h` | a 24-hour ban (`{"mode": "ban", "seconds": 86400}`) |
| `tarpit` | 24 hours in an endless SSH banner that never finishes, endlessh style (`{"mode": "tarpit", "seconds": 86400}`) |

### Pre-registered

Written into the Flagsmith experiments by `bantime setup` when they are created, before
anyone presses Start:

- Hypothesis: compared with the stock 10-minute ban, a 24-hour ban or an endless tarpit lowers
  the share of attacking addresses that make a new SSH connection attempt to any host more
  than 24 hours after their first exposure.
- Primary metric: `bantime_returned` (event `returned`), Occurrence, lower is better. It was
  chosen over knocks because counting knocks would favour the tarpit by construction: a held
  connection makes no new ones. `returned` counts a new attempt anywhere, read from the packet
  log before any ban or redirect acts on it.
- Secondary metrics: `bantime_knocks` and `bantime_guesses`, both Count, lower is better.
- Checks on the instrument: an A/A experiment (two identical 10-minute bans on their own flag
  and namespace; any difference there is noise) and the same comparison with one unit per /24,
  because one botnet can rotate through many addresses in one /24.
- Positive control: `lab/run.py planted` runs bots that were built to react to their
  treatment, on a separate Flagsmith environment, to check that the pipeline detects an effect
  that is known to be there. Result: see [the planted positive control](#the-instrument-works-planted-positive-control) above.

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
mistypes a password. These cohorts do not react to their arm. A separate reactive cohort,
used only by `planted` (below), does. Time is compressed by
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
uv run python lab/run.py planted                      # PLANTED positive control (result: top of this README)
uv run python lab/run.py status
uv run python lab/run.py down
```

The single steps are `up`, `attack [--wave N]` and `report [--no-refresh] [--update-readme]`.
Options: `--flagsmith URL`, `--admin-key`, `--time-scale` (`BT_TIME_SCALE`, 360),
`--attack-seconds` (`BT_ATTACK_SECONDS`, 480), `--waves 2`, `--variant`, `--no-refresh`,
`--update-readme`, `--planted-seconds` (`BT_PLANTED_SECONDS`, 600). `BT_BOT_CONCURRENCY` sets
scanner concurrency (12); `BT_BOARD_PORT` moves the lab board off host port 8150. Each run writes `lab/hosts.env` (Flagsmith URL, server-side key, lab
salt; keep it private) and `lab/.env` (time scale, attack seconds, project, environment). The
organisation key is not written to either file: it reaches child processes and the board
container only through `BANTIME_ADMIN_KEY` (`--admin-key` works too, but shows in process
lists). A host that fails the stats probe no longer stops the report; the report notes which
host-side counts are missing.

`planted` is the positive control. Only the `reactive` bots attack (`lab/attacker/bots.py`,
`reactive_verdict`): 320 addresses (40 /24s x 8, from `172.29.205.0/24`) against `edge-1` and
`edge-2`. Each address decides whether to come back only from what it sees on the wire, never
from the flag: a connect that times out is DROPPED (what a ban looks like), a TCP connection
whose SSH handshake never completes is STUCK (a tarpit), and an answer from sshd or a refused
port is OPEN. An address leaves for good after an unbroken run of DROPPED attempts spanning 2
lab hours or 0.5 lab hours spent STUCK; otherwise it keeps returning, so a 10-minute ban does
not deter it. 20 % of addresses (`STUBBORN_SHARE`) ignore every signal and always return, so a
treatment arm still gets some returns. The run uses its own Flagsmith environment
(`BT_PLANTED_ENVIRONMENT`, default `Planted`) with only the main experiment, runs for
`--planted-seconds`, starts no board, labels every output PLANTED, writes to
`.run/lab/planted/`, and never updates this README. Run `up` afterwards to put the servers back
on the main lab environment. Its result goes in [the planted positive control](#the-instrument-works-planted-positive-control)
at the top of this README.

The board is at <http://localhost:8150> (or `BT_BOARD_PORT`) while the lab is up. The lab integration tests run with
the lab up: `BANTIME_LAB=1 uv run pytest -m lab` (they also need `BANTIME_ADMIN_KEY` for the
kill-switch test).

`deploy/flagsmith/docker-compose.yml` brings up such a Flagsmith (2.295.2 self-hosted, with
Experimentation, Postgres and the task processor). `python deploy/flagsmith/bootstrap.py` starts
it, creates the first user and organisation, and writes an organisation API key to the
git-ignored `deploy/flagsmith/admin-key`. The lab runs against it. It has not been tried on a
public host.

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
PKG="git+https://github.com/harshbpathak/bantime@main"    # bantime is not on PyPI yet
sudo apt install -y fail2ban nftables python3-venv git
sudo python3 -m venv /opt/bantime && sudo /opt/bantime/bin/pip install "$PKG"
sudo ln -s /opt/bantime/bin/bantime /usr/local/bin/bantime
sudo install -d -m 700 /etc/bantime
chmod 600 fleet.salt                                 # copied over scp; init refuses an other-readable file
sudo git -C /etc/fail2ban init                       # optional (or etckeeper): lets `bantime ship` commit
sudo bantime init --flagsmith-url https://flags.example.com \
    --env-key <server-side key from bantime-keys.json> \
    --trusted <your home or office IP>/32 --salt-file fleet.salt
sudo bantime doctor
```

`init` adds the address you are connected from to the trusted list and prints it; check it.
For the A/A host add `--flag bantime_ssh_offender_policy_aa --namespace aa`; for the /24 host
add `--flag bantime_ssh_offender_policy_net24 --unit net24`. When every host passes
`doctor`, start the experiments with `uv run bantime setup --start --trusted <same list>
--salt-file fleet.salt`.

`docs/DEPLOY.md` has the full fleet sequence. Points worth knowing:

- Flagsmith down: a host that has already loaded the environment document keeps deciding and
  enrolling from it. Only a host that never loaded one falls back to the stock ban for
  everyone. While Flagsmith is down, exposures and events can be lost, so a host can apply a
  treatment that Flagsmith never records.
- `init --salt-file PATH` reads the salt from a file and installs it to `/etc/bantime/salt`,
  so it never appears in the process list. It refuses a file readable or writable by every
  user, warns on a group-accessible one, and cannot be combined with `--salt`. `--salt VALUE`
  still works but shows in the process list. If a different salt was already installed, `init`
  replaces it and warns that this host's identities change.
- `bantime ship` writes the config file the host actually loaded (`--config`,
  `$BANTIME_CONFIG`, else `/etc/bantime/bantime.toml`), starting from the file on disk, so
  `BANTIME_ENV_KEY` and `BANTIME_FLAGSMITH_URL` overrides are never written into it.
- `ship` finds the git repository from the jail directory, so `/etc/fail2ban/.git` and
  etckeeper's `/etc/.git` both work. It stages and commits only `jail.d/bantime.local`, plus the
  config file when that lives in the same repository (with etckeeper `/etc/bantime/bantime.toml`
  does; with `/etc/fail2ban/.git` it does not). Nothing else pending in the repository is
  staged or committed.
- The PyPI name `bantime` was free when last checked, but the package is not published.

## CLI reference

Full command reference: [docs/cli.md](docs/cli.md)

## Configuration

Full configuration reference: [docs/configuration.md](docs/configuration.md)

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
| `trusted-networks` | trait `bt_net_plain` IN the hashed trusted /24s (20 per condition) | an `{"mode": "allow"}` override on each policy flag, priority 0, created before the experiments start. Flagsmith writes an experiment's rollout override after existing overrides, so a trusted network is never banned and never enrolled. Ranges wider than /16 are refused; IPv6 trusted ranges are enforced on the host only. |
| `production-servers` | trait `bt_host_group == production` | a staged override of the chosen arm before Complete (not exercised yet). Every host left on the default group matches it, so it stages anything only if some hosts get another `--host-group`. |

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
_This entry ran no public hosts, so there are no real-attacker results, and every number in
this README comes from the lab simulation below. Real results come from public hosts running
Bantime ([Quick start: a real server](#quick-start-a-real-server)). Only attackers first exposed
at least 24 hours before the read can count as `returned`. This block is regenerated from
Flagsmith by `bantime report --refresh --update-readme README.md`._
<!-- bantime:results-live:end -->

### Lab simulation

![Share card generated by bantime report from the lab run 12 figures: per-arm identities and returns, labelled LAB SIMULATION](docs/img/share-card.png)

Scripted bots in Docker on one machine, with time compressed so one real hour is 10 seconds.
These numbers show that the pipeline ran end to end against Flagsmith once. They say nothing
about how real attackers behave.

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

## Use of Flagsmith

Flagsmith does the assignment, the measurement and the decision. Take it out and Bantime is a
fixed ban time with no answer; there is no other assignment or statistics code in the repo.

- A multivariate flag with keyed variations whose values are JSON policies the host applies.
- Experimentation end to end: exposure on the first ban through `get_experiment_flag`, an
  Occurrence primary metric, two Count secondary metrics, results with lift, interval and
  chance to win read from Flagsmith's results endpoint.
- Identities (salted hashes) and traits, a `trusted-networks` segment whose override outranks
  the experiment, and a `production-servers` segment for staging the rollout.
- A check on Flagsmith's own numbers: `bantime report` puts Flagsmith's event sum beside what
  the hosts say they sent, per metric and arm, and flags a row when the difference exceeds
  max(2, 1 % of the host count) (`RECONCILIATION_TOLERANCE` in `results.py`). A row whose host
  counts are incomplete (a host unreachable) is marked unknown, not passed.
- A results table copied from Flagsmith's results endpoint (`report --table`, also in
  `report.md` and `share-card.svg`), and a `board.json` snapshot of the board payload that
  `bantime board --snapshot` serves with no Flagsmith key. The payload is scrubbed: any string
  that looks like an IPv4 or IPv6 address or a key is replaced by `[redacted]`
  (`docs/board-payload.md`).
- An A/A experiment on its own flag and identity namespace, and a /24-keyed copy of the test on
  a third flag, because Flagsmith allows one active experiment per flag.
- A standard flag as a kill switch.
- Local evaluation with a server-side key: the SDK keeps the environment document in memory and
  refreshes it every 10 seconds, so deciding a ban makes no network call to Flagsmith.
- Shipping through Flagsmith's Complete action on the same flag, mirrored into fail2ban by
  `bantime ship`.
- A static copy of the board for GitHub Pages: `bantime board --snapshot board.json --export DIR`
  writes it from a `board.json` with no Flagsmith key, so a public page never holds a key.
- A self-hosted Flagsmith with Experimentation and its own Postgres as the events store.
- A separate Flagsmith environment (`Planted`) for the positive control, so its experiment and
  identities never mix with the main lab run (result: see [the planted positive control](#the-instrument-works-planted-positive-control)).
- Every Flagsmith object above is created by API in `bantime setup`.
- A drafted upstream finding for the Flagsmith team, from building this:
  [docs/flagsmith-findings.md](docs/flagsmith-findings.md) (the Python SDK's event retries can
  store the same batch more than once and inflate Count metrics).

## Impact

In short:

- **Who it is for:** anyone running fail2ban on an SSH server, from one hobby VPS to a fleet.
  33,443 Debian machines alone report fail2ban installed to Debian's opt-in popularity contest
  ([popcon](https://popcon.debian.org/by_inst), read 29 November 2026; a volunteer sample, so a
  lower bound).
- **What they get today:** a one-line install, two thirds of attackers held longer from the first
  hour (about 75 % fewer password guesses reaching sshd in the lab), and a kill switch.
- **What they get when enough attackers have enrolled:** a measured answer to "how long should I
  ban?", shipped as a one-line, reviewable change to fail2ban's config.
- **What it gave Flagsmith:** two findings from building it, one of them added as evidence to
  [Flagsmith #9133](https://github.com/Flagsmith/flagsmith/issues/9133): a dashboard
  that recommends rolling out an arm of an A/A test
  ([below](#what-building-it-found-in-flagsmith)).

The question comes up every time someone sets up a VPS, and the usual answer is a guess.
Bantime turns it into a result measured on the attackers that actually reach your hosts, and
the result lands as a one-line change to `jail.d/bantime.local` that any fail2ban user can
read. The same package works on one hobby VPS or a small fleet sharing one Flagsmith.

For this entry it has run only in the Docker lab, with scripted bots. Running it on public
hosts takes one install per host ([Quick start: a real server](#quick-start-a-real-server)),
and no real-attacker data has been collected yet.

It is meant to be left running on a real server, so the failure paths are part of the design;
see [Privacy and safety](#privacy-and-safety).

### What a server gets on day one, before any verdict

Every offender gets one of the three policies, so two thirds of them get a 24-hour ban or the
tarpit instead of ten minutes, and far fewer password guesses reach sshd. In lab run 12
(LAB SIMULATION, Count metrics, Flagsmith's figures):

| Arm | Guesses reaching sshd per attacker | Flagsmith lift vs ban_10m | Knocks per attacker | Flagsmith lift vs ban_10m |
|---|---:|---|---:|---|
| ban_10m (control) | 19.76 | baseline | 19.22 | baseline |
| ban_24h | 4.69 | −76.3 % (−81.1 % to −71.5 %) | 8.23 | −57.2 % (−65.4 % to −49.0 %) |
| tarpit | 5.07 | −74.3 % (−79.4 % to −69.3 %) | 8.97 | −53.3 % (−62.0 % to −44.7 %) |

This is a side effect, not the answer. A blocked or held address cannot guess, so these numbers
fall by construction, and they say nothing about whether the attacker comes back. That is why
`returned` is the primary metric. But less brute-force traffic reaching sshd while the experiment
runs is real, and the kill switch turns it all back to the stock ban in seconds.

### What it takes to get the answer

Lab run 12 enrolled about 96 attackers per arm. At a 65 % return rate, that is enough to detect a
drop of about 23 percentage points and no smaller, so a flat result there says little. This is
how many attackers per arm a real answer needs: two-sided, 80 % power, and α = 0.025 because two
treatments are compared with one control. It is a two-proportion approximation for planning;
Flagsmith's own inference is Bayesian.

| Share returning under the 10-minute ban | Drop to detect | Attackers per arm | All three arms |
|---:|---:|---:|---:|
| 30 % | 10 points | 356 | 1,068 |
| 50 % | 10 points | 470 | 1,410 |
| 65 % | 10 points | 455 | 1,365 |
| 50 % | 15 points | 206 | 618 |
| 50 % | 5 points | 1,895 | 5,685 |

The real return rate and the number of new attacking addresses a host sees per day have not been
measured; they are the first two numbers a real host produces (`fail2ban-client status sshd`,
`bantime report`). Days needed = attackers needed ÷ new offenders enrolled per day, plus 24 hours
for the last ones to have a chance to return. One host may take weeks for a 10-point answer; a
few dozen hosts on one Flagsmith project would take days. Reproduce the table with
[`scripts/power.py`](scripts/power.py).

### Answer it together: a shared experiment

One server is too slow to answer this; many small ones are not. Bantime already supports
several hosts on one Flagsmith project: the same flag and experiment, a `--host-group` trait per
fleet, and Flagsmith pooling every exposure into one result. A shared run would look like this:

- A coordinator runs `bantime setup` once on a Flagsmith project with Experimentation and hands
  each participant a server-side environment key.
- Each participant installs with the one-line installer, runs `bantime init` with that key, their
  own salt and their own `--host-group`. The kill switch is one flag for the whole project and
  stays with the coordinator; a participant leaves at any time with `install.sh --uninstall`.
- Attacker addresses never leave any host. Each participant's salt is their own, so hashed
  identities cannot be linked across participants, and the coordinator sees only hashes,
  counts and a host-group name.
- Results are read once enough attackers have enrolled, using the table above, and published
  with the A/A and /24 checks beside them.

Two limits apply. A server-side key can send any event, so the coordinator has to trust
participants, and a per-host-group breakdown is the check for one fleet skewing the result. The
same attacker hitting two participants counts as two units, which the /24 check and the
clustering caveat in [Honest limitations](#honest-limitations) already cover. This has not run
yet: it is the route to a real answer, and fail2ban users can sign up with the
[join the shared experiment](.github/ISSUE_TEMPLATE/join-shared-experiment.md) issue form.

### Beyond SSH bans

The pattern is not specific to SSH. Security settings are usually set once, by guesswork, and
never tested, because the "users" are attackers and nobody experiments on them. Bantime shows the
pieces that make it safe to do:

- a salted hash as the identity, so no address leaves the host;
- an Occurrence metric with a delay, read before the treatment can hide it, so no arm wins by
  construction;
- a fail-safe to the stock setting on any flag error or a failed treatment, and a kill switch;
- shipping the chosen arm as a reviewable config diff.

The same shape fits other settings that are guessed today, such as a web login's lockout length,
a rate limit's threshold or a WAF rule's action. That would be new code for each: Bantime only
implements the SSH case.

### What building it found in Flagsmith

Two findings for the Flagsmith team, written up in
[`docs/flagsmith-findings.md`](docs/flagsmith-findings.md):

1. **The experiment page recommends rolling out an arm of an A/A test.** On self-hosted 2.295.2,
   Bantime's A/A experiment, two identical 10-minute bans, showed "92% Winner Probability
   Confirmed … Consider rolling out ban_10m_b to all users", while the same page's 95 % interval
   ran from −16.2 % to +2.8 %. The main experiment showed the same banner at 65 %.
   ([screenshot](docs/img/flagsmith-aa-92-banner.png)). The same banner bug had already been reported
   on Flagsmith Cloud as [Flagsmith #9133](https://github.com/Flagsmith/flagsmith/issues/9133); Bantime added the self-hosted and A/A evidence
   there ([comment](https://github.com/Flagsmith/flagsmith/issues/9133#issuecomment-7260098627)).
2. **The Python SDK can store the same event batch more than once** when the server answers
   slowly, which inflates Count metrics. This is what inflated lab run 11, and Bantime's own event
   sender avoids it. In lab run 12, Flagsmith's event sums match what the hosts delivered exactly.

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
  and no address, and anything that looks like one is redacted before it is served or written
  to `board.json`. In `--snapshot` mode the board holds no key at all.

Two caveats: a board run with `bantime board` against Flagsmith is handed an organisation API
key although it only reads (the public GitHub Pages board is a keyless `--snapshot` export and
holds no key), and the watcher's status endpoint has no authentication (it binds to 127.0.0.1 by default and holds no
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

The tarpit arm lasts 24 hours, the same as the long ban, so the two differ only in holding the
connection versus dropping it. Change `seconds` in the flag value to test another length.

Count metrics were inflated in the lab. The Python SDK posts events with a fixed 3-second
timeout and re-sends a timed-out batch, and on a stalling server each attempt was stored, so
the lab run's knock and guess sums in Flagsmith came out many times larger than what the hosts
had sent. Bantime now sends `knock`, `guess` and `returned` itself (`events.py`): a 60-second
read timeout, a re-send only when the batch never reached the server, and a unique id on each
event. Dropped batches are counted on each host (`bantime status`). This sender is unit-tested,
but no captured Flagsmith report has been produced with it yet.

`bantime report` now prints a reconciliation table for each experiment (Flagsmith's sum beside
the host-side count, per metric and arm), so a repeat of that inflation would show as a flagged
row. It has not been run against a lab with the new sender yet.

`production-servers` matches every host left on the default host group (`production`), so a
"staged" override there covers the whole default fleet unless some hosts are given another
`--host-group`.

Known bugs and gaps that matter most for reading the results (the rest are in
[docs/known-gaps.md](docs/known-gaps.md)):

- `srm_p_value` is always null for API-created experiments, so no sample-ratio warning can be
  shown.
- The tarpit has to listen on all addresses for nft's redirect to reach it. It checks every 10 s
  that the `inet bantime` table exists and stops listening while it is gone, so after the table
  is removed the port can stay reachable for up to 10 s.
- In local evaluation the hosts do not read traits back, so each host times the 24 hours from
  when it first applied a policy to that address. An address that returns only to a host where
  it never tripped the jail is counted only if that host's pending buffer (900 seconds) catches a
  later exposure. Both effects make `returned` a little conservative, in every arm alike.

Fixed, each with a test that found it: the in-process hook's first document fetch now uses
the short request timeout instead of at least 30 seconds (fail2ban kills the action at 60);
`doctor` reports a missing flag as missing rather than as Flagsmith unreachable; the NFLOG
thread survives ENOBUFS and reports `FAILED` in the status file on any other read error instead
of dying silently; a truncated netlink message no longer raises; the Admin API list calls
follow pagination; returns suppressed while the kill switch is on are no longer lost; the hook
socket drops a silent client after 5 s and is created 0600 under the umask; local mode reports
`killswitch.stale_seconds` when the environment document stops refreshing; the tarpit closes its
listener while the nft table is missing, and `doctor` warns; `doctor` closes its Flagsmith client
even when the check fails. Fixed earlier: `init --help` now prints plain ASCII on the Windows
console, and the lab integration test checks the right bot address.

## Testing

```sh
uv run pytest
```

Result of the last full run (on Windows): `271 passed, 9 skipped in 12.42s` (280 tests
collected). The project sets `addopts = "-q"`, so `pytest -q` prints only dots; plain
`uv run pytest` prints that summary line.

| File | Tests |
|---|---:|
| `tests/test_admin.py` | 13 |
| `tests/test_board_export.py` | 7 |
| `tests/test_bots.py` | 13 |
| `tests/test_cli.py` | 28 |
| `tests/test_doctor.py` | 19 |
| `tests/test_events.py` | 6 |
| `tests/test_gateway.py` | 23 |
| `tests/test_hook.py` | 17 |
| `tests/test_identity_policy.py` | 20 |
| `tests/test_install_extra.py` | 10 (1 skipped off POSIX: file modes) |
| `tests/test_install_report.py` | 11 |
| `tests/test_install_script.py` | 15 (needs bash; skipped otherwise) |
| `tests/test_lab_integration.py` | 6 (skipped without the lab) |
| `tests/test_nflog.py` | 9 |
| `tests/test_open_bugs.py` | 12 (1 skipped off Linux: the hook socket) |
| `tests/test_outcomes.py` | 7 |
| `tests/test_parsing_nft.py` | 13 |
| `tests/test_pipeline_e2e.py` | 4 |
| `tests/test_provision_setup.py` | 4 |
| `tests/test_report_board.py` | 12 |
| `tests/test_ship.py` | 5 |
| `tests/test_state.py` | 5 |
| `tests/test_tarpit.py` | 3 |
| `tests/test_watcher.py` | 10 |
| `tests/test_watcher_threads.py` | 8 (1 skipped off Linux: the hook socket) |

Of the nine skipped tests in that run, six need the Docker lab and Flagsmith
(`BANTIME_LAB=1 uv run pytest -m lab`), one checks POSIX file modes and two need a Unix
socket. `provision.run_setup` and the full host pipeline are now covered in-process, without
Docker or Flagsmith: `tests/test_provision_setup.py` runs `bantime setup` against an in-memory
Admin API, and `tests/test_pipeline_e2e.py` runs a ban through to the report. Still untested:
the NFLOG socket's open and bind are only faked, and the hook socket tests run only on Linux.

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
lab/                Docker lab: server image, attacker bots (incl. the reactive cohort), compose file, run.py
deploy/flagsmith/   self-hosted Flagsmith compose, Caddy TLS, .env.example
deploy/board/       board Dockerfile
docs/DEPLOY.md      running it on real servers
docs/board-payload.md  the /api/board and board.json contract
docs/cli.md, docs/configuration.md, docs/known-gaps.md  reference pages
docs/flagsmith-findings.md  drafted upstream finding for Flagsmith
examples/lab-run-11/  board snapshot of lab run 11 (older event sender; Count metrics inflated)
examples/lab-run-12/  lab run 12: board snapshot, Flagsmith report, PLANTED report
scripts/            host install script
tests/              unit tests and the lab integration tests
```

Design docs: [Features.md](Features.md) (every feature, its files and status),
[Decision.md](Decision.md) (the architectural decisions and why), [Flow.md](Flow.md) (how a
ban, an event and a result move through the system).

## License

MIT
