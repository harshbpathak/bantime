# Bantime: architectural decisions

This file records each major design decision in Bantime: what was chosen, what else was on the table, why, and what it costs. Each one has a status and the files where it lives.

Three working notes from the build are cited below but are not published in this repository: **the spec** (the original design brief for Bantime), **the red team** (an adversarial review of that spec, looking for ways the experiment could mislead), and **the field guide** (notes from testing self-hosted Flagsmith's API and SDK by hand). Where a decision depends on one of them, the reason is written out here in full, so this file reads on its own.

Status words:

- **as built**: the code exists and a unit test or a command run shows it working.
- **partial**: some of it exists, or it exists but has never run against a real Flagsmith or a real host. The section says which part.
- **not built**: in the spec, not in the code.

"Captured" means there is saved output from a lab run in `.run/lab/`. Lab numbers come from scripted bots in Docker with compressed time. None come from real attackers. Where I am reading the code rather than quoting the code, the notes or a test, I say "inference".

All paths are relative to `bantime/`. The unit test suite is `uv run pytest`: 93 tests collected, 87 pass, and the 6 in `tests/test_lab_integration.py` skip unless `BANTIME_LAB=1` is set with the lab running.

## Contents

1. The attacker's IP address is the Flagsmith identity, as a salted HMAC hash
2. Three arms as JSON values on one multivariate flag
3. Primary metric: Occurrence of `returned`, with the 24-hour rule enforced on the host
4. The A/A run on its own flag, host and identity namespace
5. The /24 independence check
6. A fail2ban command action, handed to the watcher over a Unix socket
7. Local evaluation in the ban path, remote kept as an option
8. Fail-safe: any Flagsmith problem means the stock ban and no enrolment
9. A kill-switch flag that reverts hosts in place
10. Trusted networks: a segment override, not the experiment's audience
11. The `production-servers` segment for a staged rollout
12. One nftables table with per-element timeouts on ban and tarpit sets
13. NFLOG for counting connection attempts, before ban and redirect
14. An endlessh-style tarpit with caps, held for 24 hours
15. The watcher: dedupe, pending buffer and an at-most-once event sender
16. Local state in SQLite, hashes only, with a purge
17. Self-hosted Flagsmith
18. Provisioning Flagsmith by script with an organisation key
19. The board reads statistics only from Flagsmith's results endpoints
20. `bantime report` quotes Flagsmith and checks that the numbers were refreshed
21. `bantime ship` mirrors the rolled-out flag into fail2ban's jail file
22. The Docker lab with compressed time
23. Packaging: a pip package plus `bantime init`

---

## 1. The attacker's IP address is the Flagsmith identity, as a salted HMAC hash

| | |
|---|---|
| Decision | The unit of the experiment is the source IP. It goes to Flagsmith as `ip:<32 hex>`, the HMAC-SHA256 of the address under a fleet-wide salt, truncated to 128 bits. Raw addresses never leave the host. |
| Status | as built (hashing); the purge of local state is tested (`tests/test_state.py`) |
| Code | `src/bantime/identity.py`, `src/bantime/hook.py` (`make_identity`), `src/bantime/install.py` (salt file), `src/bantime/config.py` (`privacy` section) |

**Context.** The spec makes the IP the unit: it is assigned once, when it first trips the sshd jail, and keeps that policy on every host. The red team pointed out that IP addresses are personal data under GDPR. Flagsmith accepts any plain string as an identifier (spec, confirmed in source by the red team), so the identity does not have to be the raw address.

**Options considered.**
- Send the raw IP. Simplest, but it publishes attacker addresses into Flagsmith and onto the board, which the rules forbid.
- A plain SHA-256 of the IP. Rejected in the `identity.py` docstring: the IPv4 space is small enough to enumerate, so a plain hash can be reversed.
- A salted HMAC with one salt shared by every host. Chosen.

**Why this one.** The salt makes enumeration useless without the salt file. Every host shares the salt, so the same attacker gets the same identity, and so the same arm, on every host. The docstring calls 128 bits "plenty to avoid collisions".

**Consequences and trade-offs.**
- The salt is the secret that protects the privacy claim. Anyone with the salt and the hashes can recover `ip:` identities by enumeration. It is written with mode 0600. `bantime init --salt-file PATH` reads it from a file (refused if readable or writable by every user, exclusive with `--salt`), so it never appears in process arguments; `docs/DEPLOY.md` uses that. `--salt VALUE` still exists and does show in the process list.
- IPv4-mapped IPv6 addresses are normalised first, so `::ffff:1.2.3.4` and `1.2.3.4` are one identity (tested).
- The same module makes `net24:<hash>` from the /24 (IPv4) or /64 (IPv6). That hash is used for decision 5 and for the trusted segment (decision 10).
- Raw IPs still sit on the host: in fail2ban's database (purged by `dbpurgeage = 259200`), in the nft sets and in sshd and fail2ban logs under normal rotation. Local state is purged after `privacy.retention` (3 days), but `State.purge` has no test.
- Flagsmith keeps the hashed identities and events with no time limit. Nothing in the code deletes them. `DEPLOY.md` says to delete them by hand after the run.
- Hook output and the status endpoint carry hashes only (`test_summary_never_contains_address`).

## 2. Three arms as JSON values on one multivariate flag

| | |
|---|---|
| Decision | One multivariate flag, `bantime_ssh_offender_policy`. Control is `{"mode": "ban", "seconds": 600}` (fail2ban's shipped 10-minute default). The keyed options are `ban_24h` `{"mode": "ban", "seconds": 86400}` and `tarpit` `{"mode": "tarpit", "seconds": 86400}`. The experiment splits them in thirds (33.33 each for the two options, control gets the rest). |
| Status | as built (parsing, tested); flag creation captured in lab logs only |
| Code | `src/bantime/policy.py`, `src/bantime/provision.py` (`SPECS`, `CONTROL_JSON`), `src/bantime/hook.py` (`apply`) |

**Context.** The question is which response to a jailed IP makes it least likely to come back. fail2ban ships 10 minutes. Guides suggest an hour, a day, or incremental bans, without a measured comparison. The spec's idea is that randomisation matters here because an IP banned for 24 hours cannot also be tarpitted, and attacker populations change from day to day.

**Options considered.** The spec names exactly these three. The code also accepts a third mode, `{"mode": "allow"}`, used only for trusted networks (decision 10). Values are validated from 1 second to 30 days.

**Why this one.** A JSON value carries both the mode and the duration, so the host applies whatever the flag says without code changes, and shipping a winner is just mirroring a value (decision 21). The tarpit arm lasts 24 hours, the same as `ban_24h`, so the comparison is "hold the connection" against "drop the packets" for the same time (status notes).

**Consequences and trade-offs.**
- A bad flag value cannot hurt the host: an invalid value falls back to the stock ban (`test_hook.py` covers invalid, disabled and missing flags).
- In the lab, edge-1 enrolled identities into all three arms (captured in `wave1.log` and `demo.log`).
- The spec calls the flag `ssh_offender_policy`. The code uses `bantime_ssh_offender_policy`.

## 3. Primary metric: Occurrence of `returned`, with the 24-hour rule enforced on the host

| | |
|---|---|
| Decision | The primary metric is `bantime_returned`, an Occurrence metric on event `returned`, direction "lower is better", attached to each experiment first. `returned` is sent once per identity, on the first new connection attempt to port 22 that arrives 24 hours or more after the identity's first exposure, wherever the attempt lands (sshd, a dropped packet while banned, or the tarpit). `knock` and `guess` are Count metrics, secondary. |
| Status | as built on the host side (tested); the Flagsmith wiring is code only, captured once on older event code |
| Code | `src/bantime/outcomes.py` (`events_for`), `src/bantime/watcher.py` (`Processor._emit`), `src/bantime/state.py` (`mark_returned`), `src/bantime/provision.py` (metric creation and order), `src/bantime/nft.py` (`bt_knock` chain) |

**Context.** The original design used knock count as the primary metric. Flagsmith metrics have no time window, and the field guide notes the dashboard treats the first attached metric as primary.

**Options considered.**
- Knock count as primary. Rejected by the red team for two reasons. It favours the tarpit by construction: a held connection sends no new SYNs, so fewer new attempts get counted. And one bot can send thousands of SYNs, a long tail that Flagsmith's normal-approximation engine handles badly.
- The red team's wording, "an auth attempt reaches sshd more than 24 hours after first exposure". The spec author tightened this: a tarpitted IP never reaches sshd, so that wording still favours the tarpit.
- Occurrence of "any new SYN to port 22 on any host, 24 hours or more after first exposure". Chosen.

**Why this one.** An Occurrence metric asks a yes/no question per identity, so no arm can win by holding connections, and the long tail does not matter. Counting the attempt before the ban and the redirect (decision 13) means no arm can hide a return by blocking it. Occurrence is also immune to the duplicate event rows that inflate Count metrics (field guide READ FIRST #3), which matters because of decision 15.

**Consequences and trade-offs.**
- The 24-hour window is enforced on the host before sending, because Flagsmith cannot do it. A host only sends `returned` for attempts it observes after the window has passed.
- In local evaluation mode no traits are stored in Flagsmith, so each host times the window from its own first exposure of that identity (status notes; `gateway.identify` returns no traits in local mode). The notes call this "conservative, equal across arms". Inference: an IP first jailed on host A and seen later only on host B is timed from B's first exposure, if B ever exposes it.
- Attempts from identities this host has not exposed wait in a pending buffer for up to 900 seconds, and are replayed if the hook exposes the identity here (`test_cross_host_return_is_replayed_when_exposure_arrives`). After that they are lost.
- Only addresses first exposed 24 hours before the result is read can count. Over a short event this shrinks the usable sample.
- Tests: `test_knock_at_exactly_24h_is_returned`, `test_returned_sent_once`, `test_guess_never_triggers_returned`.
- Captured: run 11's raw results list metric 8 (returned) first, with sums 0/2/3, which fits an Occurrence metric. That run used the event code from before decision 15's sender (inference in the fact sheet, from missing `event_delivery` stats).

## 4. The A/A run on its own flag, host and identity namespace

| | |
|---|---|
| Decision | A second flag, `bantime_ssh_offender_policy_aa`, with control and one option `ban_10m_b`, both the same 600-second ban, split 50/50. It runs on its own host (`edge-aa` in the lab) with identity namespace `aa`, so its identities are `aa/ip:<hash>`. |
| Status | partial: flag, experiment and namespace exist (namespace tested); no computed A/A result exists |
| Code | `src/bantime/provision.py` (`SPECS["aa"]`), `src/bantime/hook.py` (`make_identity`), `src/bantime/results.py` (`aa_status`), `src/bantime/cli.py` (`cmd_aa`), `lab/docker-compose.yml` (`edge-aa`) |

**Context.** The spec wants an A/A run shown before the verdict, to show Flagsmith declares no false winner on this population.

**Options considered.**
- Run the A/A first on the same flag, then the real test. The red team flagged that IPs bucketed in the A/A would be re-exposed in the real run. The field guide found Flagsmith allows only one active experiment per flag, so the same flag cannot carry both at once.
- A separate flag and a separate host. Chosen, plus the namespace.

**Why this one.** The separate flag is required by the one-experiment-per-flag rule. The namespace makes sure the A/A host's events can never join to an identity in the main experiment, even if the same IP hits both hosts.

**Consequences and trade-offs.**
- It needs a dedicated host, which costs one of the fleet's hosts.
- The only captured report (lab run 11) shows the A/A experiment as "Collecting data", with 47 and 58 identities (the control's 47 is under the 50-per-arm floor) and 2 and 3 returns (under the 5-conversion floor). There has never been an A/A verdict to show.
- `aa_status` quotes Flagsmith's numbers with no verdict (tested by `test_aa_status_reading`).
- Inference from the code: the A/A uses a 50/50 split while the main experiment uses thirds.

## 5. The /24 independence check

| | |
|---|---|
| Decision | Two parts. A host-side report of how many exposed identities share a /24 (`bantime independence`, and the `independence` block in host status). And a third flag, `bantime_ssh_offender_policy_net24`, with the same arms as main, on its own host with `experiment.unit = "net24"`, so the /24 hash is the identity. |
| Status | partial: the report logic is tested; the net24 flag and experiment exist in code; the only captured run was far too small to read |
| Code | `src/bantime/identity.py` (`net_identity`), `src/bantime/state.py` (`net_groups`), `src/bantime/board_data.py` (`independence`), `src/bantime/cli.py` (`cmd_independence`), `src/bantime/provision.py` (`SPECS["net24"]`), `lab/docker-compose.yml` (`edge-net`) |

**Context.** Botnets rotate IPs, so per-IP units are not independent, and Flagsmith's interval will be too narrow. The red team rated this partly unfixable: the engine has no cluster-robust errors.

**Options considered.** Cluster by /24 or by ASN (red team). Only /24 was built. ASN would need an external lookup.

**Why this one.** The /24 is available from the address alone, with no data source. Running the same experiment keyed by /24 on its own flag gives a second result to show beside the per-IP one, which is the honest answer when the error bars cannot be fixed.

**Consequences and trade-offs.**
- It needs another dedicated host.
- Captured lab run 11: the net24 experiment had 24 identities (8/7/9), far below the floor, so no inference.
- `bantime independence` was not run for the fact sheet because it creates the `state.db` directories; its logic is covered by `test_state_independence_counts` and `test_net24_unit_groups_neighbours`.

## 6. A fail2ban command action, handed to the watcher over a Unix socket

| | |
|---|---|
| Decision | fail2ban calls a command action, `action.d/bantime.conf`, whose `actionban` runs `bantime hook ban <ip> --jail <name>`. The hook first tries the watcher's Unix socket (`/run/bantime/hook.sock`, mode 0600), where a warm SDK client handles the ban. If the socket is not there, it handles the ban in-process with a new SDK client and closes it before exit. `actionunban` is empty. |
| Status | as built for the decision logic (17 tests in `test_hook.py`, with fakes); the real fail2ban path is code only, captured in lab enrolments |
| Code | `src/bantime/install.py` (`action_conf`, `jail_local`), `src/bantime/cli.py` (`cmd_hook`), `src/bantime/hook.py` (`via_agent`, `handle_ban`), `src/bantime/watcher.py` (`_hook_server`) |

**Context.** The spec asked for a Python action (`action.d/flagsmith_experiment.py`) that calls the SDK inside fail2ban.

**Options considered.**
- A Python action inside fail2ban-server. Rejected: it runs in fail2ban's interpreter, so the SDK would have to be installed into the system Python.
- A command action that starts a fresh process per ban. Works, but every ban pays for Python start-up and an SDK client that has to fetch the environment document.
- A command action that hands off to the long-running watcher, with the in-process path as a fallback. Chosen.

**Why this one.** The package can live in its own venv. The warm client in the watcher already holds the environment document, so the ban path does not wait on Flagsmith (decision 7). The in-process fallback keeps bans working if the watcher is down.

**Consequences and trade-offs.**
- Bans end through nft element timeouts, not through fail2ban (decision 12). `bantime release <ip>` lifts one by hand.
- The in-process path must call `close()` before exit, or the buffered exposure event is lost (field guide, "Check on day one" answers). `handle_ban` does this.
- With no salt file, the hook skips Flagsmith and applies the stock ban with nft.
- `--jail` is accepted and ignored.
- The rendered jail has `maxretry = 5`, `findtime = 10m`, `action = bantime`, not configurable. In the lab (`time_scale` other than 1) `findtime` is scaled with a 30-second floor (`LAB_FINDTIME_FLOOR` in `install.py`), because the bots' password bursts are not time-scaled; `time_scale = 1` still renders `findtime = 10m`.

## 7. Local evaluation in the ban path, remote kept as an option

| | |
|---|---|
| Decision | Hosts use the Python SDK in local evaluation mode with a server-side key (`ser.`). The SDK fetches the environment document, refreshes it every 10 seconds (`environment_refresh`), and evaluates flags in-process. `get_experiment_flag` still records the exposure through the SDK's event processor. Remote mode stays available with `flagsmith.local_evaluation = false`. |
| Status | as built in code; decision logic tested with fakes; `SdkGateway` is unit-tested against a fake SDK (`tests/test_gateway.py`); captured lab runs used local mode |
| Code | `src/bantime/gateway.py` (`SdkGateway`), `src/bantime/config.py` (`flagsmith` section) |

**Context.** The spec asked for remote evaluation. Its "check on day one" list asked whether the action could call the SDK without slowing the ban path.

**Options considered.**
- Remote evaluation: one blocking HTTP call to Flagsmith per ban, so every ban waits on the network and fails when Flagsmith is slow or down.
- Local evaluation: the SDK evaluates in-process from an environment document refreshed every 10 s, with the same variants and exposures still recorded, and no network call on the ban path. Chosen.

**Why this one.** The ban path stays fast and keeps working on a slow Flagsmith, and the document fetch runs in the background with its own longer timeout (max of 30 seconds and `request_timeout`).

**Consequences and trade-offs.**
- In local mode `identify()` returns no traits, so hosts cannot agree on an identity's first exposure through a stored trait. Each host times the 24-hour window from its own first exposure (decision 3). The hook still sends `bt_first_<flag> = now` on every ban, which is meaningless in this mode (harmless for results).
- A loaded document keeps serving after Flagsmith goes away, so hosts keep enrolling (decision 8).
- Local evaluation only takes effect when the key starts with `ser.`. With any other key the gateway quietly uses remote mode.
- In remote mode the gateway reads traits through `GET /identities/?identifier=`, which returns flags without recording an exposure.

## 8. Fail-safe: any Flagsmith problem means the stock ban and no enrolment

| | |
|---|---|
| Decision | The hook's decision chain is: trusted, fixed, fallback, kill switch, Flagsmith. The first that applies wins. Any exception from Flagsmith, a missing or disabled flag, or an invalid value gives the stock ban (`policy.default_seconds`, 600 by default) and enrols nobody. If applying a non-stock policy with nft fails, the hook applies the stock ban instead. |
| Status | as built (logic tested); the live lab check (`lab/run.py failsafe`) has no captured output |
| Code | `src/bantime/hook.py` (`decide`, `handle_ban`), `src/bantime/cli.py` (`cmd_hook`, hidden `--flagsmith-url`), `lab/run.py` (`failsafe`), `tests/test_hook.py` |

**Context.** The spec: "if Flagsmith is unreachable it applies fail2ban's default ban and enrols nobody." A security tool must never leave an offender unbanned because a dependency failed.

**Options considered.** Fail open (let the address through) was never on the table. The choice was what counts as "unreachable" in local mode.

**Why this one.** The stock ban is what the host would do without Bantime, so failure costs nothing compared to a plain fail2ban install. Not enrolling keeps the experiment clean: Flagsmith never sees an exposure for an address that got the fallback.

**Consequences and trade-offs.**
- In local mode "unreachable" only means "the environment document was never loaded". Once it is loaded, the host keeps deciding and enrolling from it when Flagsmith is down. `README.md` says this; `docs/DEPLOY.md` says the opposite ("enrol nobody until it is back") and is wrong.
- Inference: exposures sent while Flagsmith is down may be dropped after the SDK's 3 attempts, so a host can apply a treatment arm that Flagsmith never records.
- The lab check forces the in-process path with the hidden `hook --flagsmith-url` pointing at a dead address.

## 9. A kill-switch flag that reverts hosts in place

| | |
|---|---|
| Decision | A boolean flag, `bantime_kill_switch`, off by default, read at environment level. The watcher polls it every 5 seconds. When it turns on: every tarpitted address becomes a stock ban, bans longer than the default are cut to the default, events are suppressed, and the hook enrols nobody. `bantime killswitch on|off|status` flips it from the owner side. |
| Status | as built for the hook path, nft revert and event suppression (tested); the live lab test is skipped and there is no captured run |
| Code | `src/bantime/watcher.py` (`_killswitch_loop`, `Processor._emit`), `src/bantime/nft.py` (`revert_to_default`), `src/bantime/hook.py` (kill-switch branch), `src/bantime/cli.py` (`cmd_killswitch`), `src/bantime/provision.py` (`FLAG_KILL`) |

**Context.** The spec lists the kill switch with the trusted segment and console access as the answer to "locking yourself out" and to anything going wrong mid-run.

**Options considered.** Pausing the Flagsmith experiment would stop new assignments but would not undo tarpits already in the nft sets. A flag the hosts watch can undo them.

**Why this one.** One click in Flagsmith takes every host back to plain fail2ban behaviour within one document refresh (10 seconds) plus one poll (5 seconds), including addresses already being treated.

**Consequences and trade-offs.**
- The Flagsmith experiment keeps running. Hosts just stop sending it data.
- If the poll fails, the watcher keeps the last known state and records the error.
- Tests: `test_kill_switch_means_stock_ban_and_no_exposure`, `test_kill_switch_revert`, `test_kill_switch_suppresses_events`.

## 10. Trusted networks: a segment override, not the experiment's audience

| | |
|---|---|
| Decision | Trusted networks are handled in two layers. On each host, a local list (`trusted.networks`: loopback, `--trusted` values, and the current SSH client from `$SSH_CLIENT`) goes into fail2ban `ignoreip`, the nft `trusted4`/`trusted6` sets and the hook's first check. In Flagsmith, a `trusted-networks` segment matches the salted /24 hash (trait `bt_net_plain`), and a segment override on each policy flag serves `{"mode": "allow"}`, created before the experiments start. No experiment audience is used. |
| Status | partial: trusted /24 hashing is tested; segment and override creation is code only (captured in `up.log` and `demo.log`) |
| Code | `src/bantime/config.py` (`is_trusted`), `src/bantime/install.py` (`ssh_client_ip`, `jail_local`), `src/bantime/nft.py` (trusted sets), `src/bantime/hook.py` (trusted branch, `TRAIT_NET`), `src/bantime/provision.py` (`trusted_net_hashes`, `trusted_rules`, `ensure_segment_override`) |

**Context.** The spec wants your own IPs and CI runners excluded from the experiment and never banned. The field guide's correction for Bantime says to use `trusted-networks` as the experiment's audience (one segment only, with a "not in trusted networks" rule), or to keep a higher-priority segment override on the flag.

**Options considered.**
- Trusted networks as the experiment's single audience segment. The field guide confirms an audience can hold at most one segment and cannot change once the experiment runs. Not chosen.
- A segment override that outranks the experiment's rollout override. Chosen. The status notes say the builder checked in Flagsmith's source that the rollout override is written after existing overrides, and saw it live in local mode: a listed /24 got `allow` and was not enrolled.
- Host-side only. Kept as the first line, but on its own it would not show the exclusion in Flagsmith.

**Why this one.** Inference: with an override, the trusted list can be updated with a PUT while the experiment runs (`setup` re-runs update the segment), which an audience cannot. The host list stops a lockout even if Flagsmith is down.

**Consequences and trade-offs.**
- The segment covers IPv4 only. `trusted_net_hashes` skips IPv6 ("enforced on the host") and refuses ranges wider than /16. Hashes are packed 20 per condition.
- `setup --trusted` needs the fleet salt file to hash the ranges.
- The rule is only the `bt_net_plain` IN conditions. An earlier `bt_trusted == "true"` condition, a trait no code set, was removed.
- Trusted sources are not logged by the knock rule, so they never produce events.
- The original task brief listed "trusted networks as the single audience segment". That is the field guide's suggestion, not what was built.

## 11. The `production-servers` segment for a staged rollout

| | |
|---|---|
| Decision | A segment `production-servers` matching trait `bt_host_group == production`. Hosts send their `host_group` as a trait with every flag call. The idea is a staged override on this segment before completing the experiment for everyone. |
| Status | partial: created by `setup` (captured); never exercised in the lab (status notes) |
| Code | `src/bantime/provision.py` (`production_rules`), `src/bantime/hook.py` (`TRAIT_HOST_GROUP`), `src/bantime/ship.py` (probe traits) |

**Context.** The spec lists it for "staging the winner's rollout before it goes to everyone". The field guide adds that `complete` with a rollout decision already ships to the whole environment, so a staged rollout needs ordinary segment overrides after or instead of that.

**Why this one.** A host-group trait is the cheapest way to tell hosts apart in Flagsmith.

**Consequences and trade-offs.** `production` is every host's default group, so an override on this segment covers the whole default fleet unless some hosts are given another group (the lab gives `edge-2` the group `staging`). `ship` sends the same trait on its probe identity, so a staged override reaches it.

## 12. One nftables table with per-element timeouts on ban and tarpit sets

| | |
|---|---|
| Decision | Everything lives in `table inet bantime`: trusted, ban and tarpit sets for IPv4 and IPv6, and three chains (`bt_knock`, `bt_tarpit`, `bt_filter`). Ban and tarpit sets have `flags timeout`, and each policy is one element with its own timeout. `firewall apply` replaces the table atomically and carries live ban and tarpit elements over. |
| Status | as built (ruleset contract and set scripts tested; `bantime firewall show` run); real kernel loading is code only. The status notes claim `nft -c` accepted the ruleset on bookworm nft 1.0.6, with no saved output |
| Code | `src/bantime/nft.py`, `src/bantime/install.py` (`bantime-firewall` unit), `src/bantime/cli.py` (`cmd_firewall`, `cmd_release`) |

**Context.** The spec asks for "an nftables set element with a per-element timeout for the two bans, or a redirect to the tarpit listener".

**Options considered.** Letting fail2ban add and remove rules through its own actions, or editing the host's existing ruleset. Both would tie Bantime to how each host's firewall is set up.

**Why this one.** A separate table never edits or depends on other rules, and `nft delete table inet bantime` removes all of it. Per-element timeouts mean the kernel lifts each ban on time even if every Bantime process is stopped, which is why `actionunban` can be empty.

**Consequences and trade-offs.**
- Moving an address between arms is one nft transaction (add-then-delete on both sets, then add to the target), so it is safe when the element is absent.
- The tarpit port (2222) only accepts redirected connections or loopback. Inference: if the table is removed while the tarpit runs, port 2222 is open to anyone.
- `bt_filter` sits at `filter - 1` and accepts trusted sources on port 22 before the ban drop.

## 13. NFLOG for counting connection attempts, before ban and redirect

| | |
|---|---|
| Decision | The `bt_knock` chain hooks prerouting at priority -160, before NAT, and logs every new SYN to port 22 from a non-trusted source to NFLOG group 7. The watcher reads that group with a pure-Python netlink reader (needs CAP_NET_ADMIN). Setting `watcher.kernel_log` switches to a `log prefix "bantime-knock "` rule and kernel-log parsing instead. |
| Status | as built for buffer parsing and the rule order (tested, and `firewall show` prints the rule before ban and redirect); the NFLOG socket itself is code only. Captured: the A/A watcher log shows "reading connection attempts from NFLOG group 7" |
| Code | `src/bantime/nft.py` (`render_ruleset`), `src/bantime/nflog.py`, `src/bantime/logparse.py`, `src/bantime/watcher.py` (`_nflog_thread`, `_kernel_thread`) |

**Context.** The spec asks for "an nftables log rule that tags every new connection attempt to port 22, including ones dropped while banned." Decision 3 needs attempts counted wherever they land.

**Options considered.** Counting from sshd logs alone misses banned and tarpitted attempts. Counting at the filter hook would miss tarpitted attempts, which are redirected in NAT prerouting first. The kernel log works without NFLOG but goes through syslog parsing.

**Why this one.** Priority -160 runs before the NAT redirect and before the filter drop, so a banned, tarpitted or untreated attempt all look the same to the counter. NFLOG hands packets straight to the watcher.

**Consequences and trade-offs.** Each SYN gives (source, source port, destination port). SYN retransmits of the same attempt are deduplicated in the watcher (decision 15). The NFLOG reader needs CAP_NET_ADMIN. The `bantime-watch` unit sets no `User=`, so it runs as root (inference from `install.py`).

## 14. An endlessh-style tarpit with caps, held for 24 hours

| | |
|---|---|
| Decision | `bantime tarpit` is an asyncio listener on port 2222. It never sends an SSH version string. It sends one random short line every `delay` (10 seconds by default) for as long as the client stays. Caps: 1024 total clients, 16 per source address, the total lowered to fit RLIMIT_NOFILE, and SO_SNDBUF 1 on each socket. It writes counters, never addresses, to `tarpit.json`. |
| Status | as built (`test_tarpit.py`: lines never start with `SSH-`, per-source cap and drip, global cap); the live cap probe in `lab/run.py failsafe` has no captured output |
| Code | `src/bantime/tarpit.py`, `src/bantime/install.py` (`bantime-tarpit` unit: MemoryMax 256M, LimitNOFILE 8192, ProtectSystem=strict), `src/bantime/nft.py` (`bt_tarpit` redirect) |

**Context.** The spec names endlessh as the model and asks for a connection cap "so it cannot exhaust the host". The SSH protocol lets a server send other lines before its version string, which is the trick.

**Options considered.** Running endlessh itself would add a C binary and its own config to every host. A Python asyncio listener ships in the same package.

**Why this one.** One process per host, no extra install, and the counters feed the board's "cost of the tarpit" number (open sockets, peak open sockets), labelled host-side.

**Consequences and trade-offs.**
- Above a cap, new connections are aborted at once. A client stuck on the tarpit only frees its slot when a write fails, because the tarpit never reads.
- Captured lab run 11 host stats show a tarpit peak of 6 open sockets on edge-2 and 5 on edge-net.

## 15. The watcher: dedupe, pending buffer and an at-most-once event sender

| | |
|---|---|
| Decision | `bantime watch` turns NFLOG packets and sshd log lines into `knock`, `guess` and `returned` events. Knocks are deduplicated by identity and source port for 180 seconds. Attempts from unexposed identities wait up to 900 seconds. Events go through Bantime's own `EventSender`: it posts `{"events": [...]}` to `<base>/v1/events` with a 60-second read timeout, retries a batch only on connection refused or connect failure or on HTTP 429/502/503/504, and drops it on a read timeout. Each event carries a unique `metadata.bantime_event_id`. Exposures stay on the SDK. |
| Status | as built for the logic (`test_outcomes.py`, `test_watcher.py`, `test_events.py`); the current sender has never produced a captured Flagsmith report |
| Code | `src/bantime/watcher.py`, `src/bantime/outcomes.py` (`Deduper`, `PendingBuffer`), `src/bantime/events.py`, `src/bantime/gateway.py` (`track`, `sender`), `src/bantime/logparse.py` |

**Context.** The field guide found the SDK's event request has a fixed 3-second timeout and retries a timed-out batch. On the shared lab, event POSTs stalled for 5.6 to 6.8 seconds, so batches were stored, timed out, and were stored again. Exposures and Occurrence metrics are deduplicated per identity by Flagsmith; Count metrics are not.

**Options considered.**
- The SDK's `track_event` for custom events. Rejected after a lab run where the knock and guess totals came out many times larger than what hosts sent.
- At-least-once with a longer timeout. Still duplicates on a stalled server.
- At-most-once: retry only when the batch provably never arrived or the server said it did not store it. Chosen.

**Why this one.** Losing a few events on a read timeout biases nothing between arms. Duplicating them inflates Count metrics by an unknown factor. The event id lets anyone find a duplicate that still slips through.

**Consequences and trade-offs.**
- Dropped events are counted (`dropped_uncertain`, `dropped_rejected`, `dropped_overflow`) and shown in host stats as `event_delivery`.
- The buffer holds at most 50000 events (`max_buffered_events`); the oldest are dropped first.
- `guess` sends one event per failed password line, times the "message repeated N times" count.
- Run 11's Count numbers were produced before this sender existed and are almost certainly inflated (knocks summed to 25021 / 14425 / 11988 in Flagsmith against host-side counts in the low hundreds). The README's lab block (still run 11) leaves them out; `report.md` and `report.json` for run 11 still hold them. Do not quote those Count lifts.
- A shakedown run crashed the A/A watcher with "database is locked" after SDK send timeouts (captured traceback in `.run/lab/dead/aa-bantime-watch.log`). That led to decision 16's locking.

## 16. Local state in SQLite, hashes only, with a purge

| | |
|---|---|
| Decision | Each host keeps a SQLite database (WAL) at `/var/lib/bantime/state.db` with `exposures`, `decisions` and `meta` tables. It stores hashed identities, variant, policy JSON, first exposure, counts and `returned_at`. One shared connection sits behind a lock and retries on "locked" or "busy". Rows whose `last_applied` is older than `privacy.retention` (3 days) are purged every 600 seconds. |
| Status | as built for exposure, counts, per-arm and /24 grouping (tested); `State.purge` is tested (`tests/test_state.py`) |
| Code | `src/bantime/state.py`, `src/bantime/watcher.py` (`_housekeeping_loop`) |

**Context.** The hook (another process, or a socket thread in the watcher) writes exposures; the watcher threads read them to decide whether an attempt counts and to mark `returned` once.

**Options considered.** Separate connections per thread or process. That is what crashed in the shakedown run.

**Why this one.** SQLite needs no server and survives restarts, so `returned` is still sent once per identity after the watcher restarts. The single locked connection was the fix for the captured crash.

**Consequences and trade-offs.** The hook in-process path opens its own `State`, so two processes can still write at once; the retry covers that. If the database cannot be opened the hook still bans, without recording.

## 17. Self-hosted Flagsmith

| | |
|---|---|
| Decision | Bantime targets a self-hosted Flagsmith with Experimentation on. `deploy/flagsmith/docker-compose.yml` pins Flagsmith 2.295.2 with Postgres, the task processor, the board, and an optional Caddy profile for TLS. The lab uses a shared self-hosted instance at `localhost:8000`. |
| Status | not built as a running thing: the compose file has never been started, and `deploy/board/Dockerfile` has never been built (status notes) |
| Code | `deploy/flagsmith/docker-compose.yml`, `deploy/flagsmith/Caddyfile`, `deploy/board/Dockerfile`, `docs/DEPLOY.md` |

**Context.** The spec wants "self-hosted deployment from the stock docker-compose" on screen and "the app on the server" (self-hosted Flagsmith plus the public board) so the entry reads as an app with a real A/B test.

**Options considered.** Flagsmith's hosted service. The spec chose self-hosting for the track story. The field guide's correction says to pin a version rather than use `flagsmith:latest`.

**Why this one.** The protected server runs the app the experiment is part of, and everything stays in one place the owner controls.

**Consequences and trade-offs.**
- Open-source self-hosted Flagsmith allows one project per organisation (field guide READ FIRST #1).
- The warehouse connection uses the Flagsmith database (`setup` creates it if none exists).
- `srm_p_value` is always null for experiments created by API, so no SRM warning can ever be shown.
- `DEPLOY.md` suggests 2 GB RAM for the Flagsmith box. The owner still has to supply the box, the domains and the secrets (`POSTGRES_PASSWORD`, `DJANGO_SECRET_KEY`, `WAREHOUSE_CREDENTIALS_SECRET`, `BANTIME_BOARD_KEY`).

## 18. Provisioning Flagsmith by script with an organisation key

| | |
|---|---|
| Decision | `bantime setup` creates or finds everything through the admin REST API: project, environment, server key `bantime-hosts`, warehouse, 4 flags, 3 metrics, 2 segments, the trusted override and 3 experiments. It is idempotent. Experiments start only with `--start`. Owner commands (`setup`, `report`, `aa`, `killswitch`, `board`) use an organisation API key; hosts only ever get the server-side environment key. |
| Status | partial: the Admin API client is unit-tested (`tests/test_admin.py`, including pagination); `run_setup` has no unit test; runs captured in `setup.json`, `up.log` and `demo.log` |
| Code | `src/bantime/provision.py`, `src/bantime/admin.py`, `src/bantime/cli.py` (`cmd_setup`, `_admin_from`) |

**Context.** The demo needs fresh experiments for each lab run, and a real deployment needs the same objects without clicking through the dashboard. The field guide showed the whole experiment can be made by REST, but every variation must be listed in `multivariate_feature_state_values` and experiment start is a separate call.

**Why this one.** One command a new owner can re-run. Splitting keys keeps the organisation key off attacked hosts.

**Consequences and trade-offs.**
- GETs are retried 3 times; writes are never retried.
- The order matters: the trusted override is created before experiments start, and `returned` is attached first.
- `setup --write-json` writes the environment key, server key and ids to a file; keep it private. The client-side environment key is never used by any Bantime process (inference).
- `lab/run.py` passes the admin key on the command line (`--api-key`) to `bantime report` and `bantime killswitch`, so it shows in process listings and tracebacks. A full organisation key ended up in plain text in `.run/lab/demo.log`. Rotate that key; do not share `.run/`.

## 19. The board reads statistics only from Flagsmith's results endpoints

| | |
|---|---|
| Decision | `bantime board` is a stdlib HTTP server (`/`, `/static/*`, `/api/board`, `/healthz`). Every statistic comes from Flagsmith's experiment `results` and `exposures` endpoints. Host status endpoints add host-side numbers (tarpit sockets, local counts), labelled as host-side. It caches for 30 seconds, can ask Flagsmith to refresh (at most every 300 seconds, off by default), holds the Flagsmith key server-side and sends strict CSP headers. `--snapshot PATH` serves a `board.json` written by `bantime report` instead, with no Flagsmith key, re-reading it when it changes. Both modes scrub the payload: any string that looks like an address or a key becomes `[redacted]`. The payload contract is `docs/board-payload.md`. |
| Status | partial: the server, snapshot mode and payload scrubbing are unit-tested (`tests/test_report_board.py`); the lab board container started (captured in `up.log`); no public deployment |
| Code | `src/bantime/board.py`, `src/bantime/board_data.py`, `src/bantime/results.py`, `src/bantime/board_static/` |

**Context.** The spec: the board "reads Flagsmith's results endpoint and nothing else for its statistics" and shows lift, interval and win probability exactly as Flagsmith reports them.

**Options considered.** Computing statistics on the board from host counts would make Bantime a second, unchecked stats engine, and Flagsmith would only be a randomiser.

**Why this one.** The numbers on the board then match Flagsmith's results page, which is what the judges can check. Showing no winner label follows the field guide: "winning" is not an API field.

**Consequences and trade-offs.**
- When Flagsmith returns null inference, the board shows "collecting data".
- It is given an organisation (admin-level) key although it only reads. It binds `0.0.0.0:8150` by default; the deploy compose publishes it on 127.0.0.1 behind Caddy and sets refresh every 900 seconds.
- With `refresh_every` left at 0 the board never asks Flagsmith to recompute.

## 20. `bantime report` quotes Flagsmith and checks that the numbers were refreshed

| | |
|---|---|
| Decision | `bantime report` fetches each experiment's results and exposures, optionally refreshes them and waits until `as_of` moves (90 seconds by default), writes `report.md` and `report.json`, and can replace the README block between `<!-- bantime:results-live|results-lab:start/end -->` markers. It computes no statistics, only sum/n per arm. |
| Status | partial: shaping and README replacement tested; one successful captured run against Flagsmith (lab run 11, on older event code); lab run 12's report step failed with connection refused on `localhost:8000` |
| Code | `src/bantime/report.py`, `src/bantime/results.py` (`fetch`, `shape_experiment`), `src/bantime/cli.py` (`cmd_report`) |

**Context.** The spec wants "one command that regenerates every number in the README from Flagsmith". The status notes say the shared task queue can lag or drop a refresh.

**Why this one.** Checking `as_of` means the report says when its numbers may be stale instead of quietly printing old ones. Lab and live data go into different blocks, chosen by the label.

**Consequences and trade-offs.** The README lab block is run 11's output and needs regenerating (see decision 15 and the fact sheet's known problems). Run 11's host stats are missing edge-1.

## 21. `bantime ship` mirrors the rolled-out flag into fail2ban's jail file

| | |
|---|---|
| Decision | A person ends the experiment in Flagsmith with `complete` and a rollout decision. `bantime ship` then evaluates the flag for this host through a transient probe identity (`bantime/ship-probe`, remote, with this host's `bt_host_group`), and writes `/etc/fail2ban/jail.d/bantime.local` and the config file the host loaded (`--config` / `$BANTIME_CONFIG`, else `/etc/bantime/bantime.toml`). It prints a unified diff, finds the git repository from the jail directory (`/etc/fail2ban/.git` or etckeeper's `/etc/.git`), commits only the jail file plus the config when it is in the same repository, and runs `fail2ban-client reload sshd`. A ban winner also becomes the fallback ban. `--fixed` makes the host stop asking Flagsmith. `--policy JSON` ships a given value without asking Flagsmith. |
| Status | partial: diff and write tested and run (`ship --policy '{"mode":"ban","seconds":86400}' --root`: diff `bantime 600 -> 86400`, second run "already shipped: no change"); commit scope, config path and etckeeper repository unit-tested (`tests/test_ship.py`); reading from Flagsmith is code only; `lab/run.py ship` has no captured output |
| Code | `src/bantime/ship.py`, `src/bantime/install.py` (`jail_local`), `src/bantime/cli.py` (`cmd_ship`), `lab/run.py` (`ship`) |

**Context.** The spec: "a person rolls it out on the same flag; Bantime mirrors the flag value into `jail.local` as a committed diff." The field guide found `complete` with `rollout_decision: variant` already sets the environment default so every identity is served that option, and warns that the default's `value` field still holds the control value, so you must read what an identity is served.

**Options considered.** Having `ship` pick the winner itself. Rejected: shipping is the person's decision in Flagsmith. `ship` refuses while the probe identity is still in a running experiment or the flag is disabled.

**Why this one.** The probe identity reads the served value the way the field guide says to, and the diff gives a reviewable change in the host's own config.

**Consequences and trade-offs.**
- It writes `jail.d/bantime.local`, not `jail.local`.
- It writes the config the host actually loaded, starting from the file on disk, so `BANTIME_ENV_KEY` and `BANTIME_FLAGSMITH_URL` overrides are never written into it.
- It stages and commits only the files it wrote (`git add -- <files>`, `commit --only`), so unrelated pending changes stay out of the commit.
- With `/etc/fail2ban/.git` the config in `/etc/bantime` is outside the repository and is not committed; with etckeeper's `/etc/.git` both files are committed together.
- Inference: in local mode, hosts pick up the rolled-out value from the next document refresh (10 seconds) even before `ship` runs. `ship` makes the result permanent and survives Flagsmith going away.
- The lab entrypoint puts `/etc/fail2ban` under git so `ship` has something to commit into.

## 22. The Docker lab with compressed time

| | |
|---|---|
| Decision | `lab/run.py` drives four Debian bookworm containers with real sshd, fail2ban, nftables and rsyslog, each installed with `bantime init`: `edge-1` (main, group production), `edge-2` (main, group staging), `edge-aa` (A/A, namespace `aa`) and `edge-net` (net24). Scripted asyncssh bots attack from IP aliases on `172.29.0.0/16`. `policy.time_scale` divides every duration on the host only (default 360: one real hour is 10 seconds, the 24-hour window is 240 seconds). Flag values always carry real seconds. |
| Status | partial: lab runs captured (enrolment in `wave1.log` and `demo.log`, one report for run 11); `failsafe`, `killswitch`, `ship` and the lab pytest marker have no captured output; lab run 12 failed at the report step; the planted positive control (`lab/run.py planted`) is built but has not been run |
| Code | `lab/run.py`, `lab/docker-compose.yml`, `lab/server/`, `lab/attacker/bots.py`, `src/bantime/config.py` (`scaled`, `return_window_host`), `tests/test_lab_integration.py` |

**Context.** There is no real fleet yet, and real time would need days for one 24-hour window.

**Options considered.** Waiting for real traffic on VPS hosts (the spec's plan, still to be done), or a pure simulation without fail2ban and nft. The lab runs the real host stack so the plumbing is exercised.

**Why this one.** It shows the whole pipeline in minutes on one machine. Keeping the scaling on the host means the Flagsmith flags and metrics are exactly the ones a real fleet would use.

**Consequences and trade-offs.**
- Bot populations: scanners from 150 /24s with 1 address each, one burst then gone; returners from 30 /24s with 3 addresses, returning every 8 lab hours; workers from 15 /24s with 3 addresses, one guess about every 90 lab minutes; and an admin from trusted 172.29.0.50 who mistypes. That is 285 attacker addresses per wave. Each wave shifts addresses by `wave*50` within the same /24s. These bots do not react to their arm, so the main lab run says nothing about which arm works.
- Planted positive control: a separate `reactive` cohort (320 addresses, 40 /24s x 8, against `edge-1` and `edge-2`) decides whether to return only from what it observes on the wire (DROPPED, STUCK or OPEN), never from the flag; 20 % of addresses are stubborn and always return. `lab/run.py planted` runs it alone on its own Flagsmith environment (`BT_PLANTED_ENVIRONMENT`, default `Planted`) for `--planted-seconds` (default 600), labels every output PLANTED, writes to `.run/lab/planted/` and never updates the README. The point is to check that the pipeline detects an effect known to be there. It has not been run.
- `findtime` is scaled by `time_scale` with a 30-second floor.
- The shared machine was heavily loaded, and a full run could starve sshd so bots never hit 5 failures (status notes). `BT_BOT_CONCURRENCY` tunes scanner load.
- The board container assumes Flagsmith at `host.docker.internal:8000`.
- `lab/hosts.env` holds the server key and fleet salt; `lab/.env` holds only time scale, attack seconds, project and environment. The org key reaches child processes and the board container only through `BANTIME_ADMIN_KEY`. Both files are git-ignored; keep them private.

## 23. Packaging: a pip package plus `bantime init`

| | |
|---|---|
| Decision | Bantime is one Python package (`bantime` 0.1.0, Python 3.11+, depends on the Flagsmith Python SDK and `requests`) with a `bantime` console script. `sudo bantime init --flagsmith-url ... --env-key ...` writes the config (mode 0600), salt, nft file, fail2ban action, jail and `fail2ban.d` purge setting, and three systemd units (`bantime-firewall`, `bantime-tarpit`, `bantime-watch`). On a real host it loads nft, enables the units and restarts fail2ban. It auto-trusts the current SSH client. |
| Status | partial: `init` tested and run with `--root`; the package is not published; `init` has never run on a real host outside the lab containers (where it runs with `--no-systemd`) |
| Code | `pyproject.toml`, `src/bantime/install.py`, `src/bantime/cli.py` (`cmd_init`), `src/bantime/doctor.py` |

**Context.** The spec asks for `pip install bantime` and one `init` command.

**Options considered.** A distro package or a shell installer. A pip package keeps one code base for hosts, owner commands and the board image.

**Why this one.** One command installs a host and the same command sets up the lab containers, so the lab exercises the real installer.

**Consequences and trade-offs.**
- Not published. The team rule forbids publishing from the build machine. The field guide says the PyPI name was free when checked; the status notes say it was not checked. `DEPLOY.md` uses a `PKG=` variable (for example `git+<repo URL>`).
- Auto-trusting `$SSH_CLIENT` stops the person running `init` from locking themselves out; `--no-trust-ssh-client` turns it off.
- `bantime doctor` checks the whole path, from config and salt to Flagsmith reachability and the kill switch. The status notes say it passed on all four lab hosts, with no saved output.
- `init` keeps an existing salt file (tested by `test_init_keeps_existing_salt`) unless a different salt is given, which replaces it with a warning (`test_init_warns_when_replacing_a_different_salt`).
