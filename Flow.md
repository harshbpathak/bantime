# Bantime: flows

This file walks through every major flow in Bantime, step by step, with a diagram, the files involved and what happens when something fails. Read `Decision.md` first for the reasons behind the design.

Each flow starts with a run status line. These are the words used:

- **Run in the lab**: saved output in `.run/lab/` shows it ran on the Docker lab. Lab traffic is scripted bots with compressed time, never real attackers.
- **Tests only**: unit tests cover the logic with fakes; no saved run exists.
- **Never run end to end on the current code**: some or all of it has never completed, or only completed on older code.

No flow has ever run on a real host with real attackers. All paths are relative to `bantime/`.

## Contents

1. Install and setup (`bantime setup`, then `bantime init` on each host)
2. An attacker's first offence: fail2ban ban, exposure, policy applied
3. A later return: the attempt recorded, the 24-hour `returned` rule, events sent
4. The tarpit connection lifecycle
5. Flagsmith unreachable
6. The kill switch
7. The A/A experiment
8. The /24 experiment
9. Results refresh and the board
10. `bantime report`
11. Shipping the winner: `complete` with a rollout decision, then `bantime ship`
12. The lab run end to end

---

## 1. Install and setup

Run status: `bantime setup` run in the lab (captured in `.run/lab/setup.json`, `up.log`, `demo.log`). `bantime init` run in the lab containers with `--no-systemd`, and with `--root` for the fact sheet. Never run on a real host, so the systemd and `fail2ban` restart steps have never run. The deploy compose for Flagsmith has never been started.

Files: `src/bantime/cli.py` (`cmd_setup`, `cmd_init`), `src/bantime/provision.py`, `src/bantime/admin.py`, `src/bantime/install.py`, `src/bantime/identity.py`, `src/bantime/nft.py`, `src/bantime/doctor.py`, `docs/DEPLOY.md`, `deploy/flagsmith/docker-compose.yml`.

There are two halves. The owner provisions Flagsmith once with an organisation API key. Each host is then installed with only the server-side environment key.

```mermaid
sequenceDiagram
    actor Owner
    participant CLI as bantime CLI (owner)
    participant FS as Flagsmith admin API
    participant Host as Host (root shell)
    Owner->>Owner: write_salt to fleet.salt (one salt for every host)
    Owner->>CLI: bantime setup --trusted CIDR --salt-file fleet.salt --write-json keys.json
    CLI->>FS: find or create project, environment, server key bantime-hosts
    CLI->>FS: find or create warehouse connection (Flagsmith database)
    CLI->>FS: 3 multivariate policy flags + bantime_kill_switch
    CLI->>FS: metrics bantime_returned (occurrence), bantime_knocks, bantime_guesses (count)
    CLI->>FS: segments trusted-networks (salted /24 hashes), production-servers
    CLI->>FS: segment override trusted-networks to allow, on each policy flag
    CLI->>FS: 3 experiments, returned attached first, status created
    CLI-->>Owner: ids and keys in keys.json, the host init line
    Owner->>CLI: bantime setup --start
    CLI->>FS: POST experiments start
    Owner->>Host: pip install (PKG), copy fleet.salt (chmod 600), then sudo bantime init --flagsmith-url URL --env-key SERVER_KEY --salt-file fleet.salt
    Host->>Host: write bantime.toml (0600), salt (0600), bantime.nft
    Host->>Host: write action.d/bantime.conf, jail.d/bantime.local, fail2ban.d/bantime.local
    Host->>Host: write 3 systemd units, trust the current SSH client
    Host->>Host: load table inet bantime, enable units, restart fail2ban
    Owner->>Host: bantime doctor
```

Steps:

1. The owner makes one fleet salt and keeps it private. It must be the same on every host, or the same attacker gets a different identity on each one.
2. `bantime setup` (with `--trusted` and `--salt-file` if there are trusted ranges to hash) creates everything listed in the diagram. It is idempotent: a re-run finds existing objects and updates the trusted segment with a PUT.
3. Experiments are created in status `created`. Set the trusted networks first, then run `setup --start`. The override has to exist before Start (`Decision.md` section 10).
4. On each host, `bantime init` renders and writes the files, then on a real host loads nft, runs `systemctl enable --now bantime-firewall bantime-tarpit bantime-watch` and restarts fail2ban.
5. `bantime doctor` checks config, salt, SSH-client trust, the nft table, the jail's action, the tarpit port, how fresh the watcher's status is, Flagsmith reachability and the flag value, and the kill switch. It exits 1 on any failure.

Failure paths:

- `setup` with `--trusted` but no `--salt-file` stops with an error.
- `init` on a non-POSIX system without `--root` stops. With `--root` it only renders files and loads nothing.
- `init` keeps an existing salt file unless a different salt is given (`--salt` or `--salt-file`); then it replaces it and warns that this host's identities change.
- `init --salt-file` refuses a file readable or writable by every user, warns on a group-accessible one, and cannot be combined with `--salt`.
- Admin API GETs are retried 3 times; writes are not. A failed write leaves the setup half done; re-run it.
- `doctor` prints a fix for each failure. If Flagsmith is unreachable it says that every offender will get the stock ban until it is fixed.
- If the owner forgets `--start`, hosts get the control value with no experiment, so nobody is enrolled.
- `--salt VALUE` still works but shows in process listings; `--salt-file` (what `DEPLOY.md` now uses) does not.

## 2. An attacker's first offence

Run status: run in the lab. Edge-1 enrolled identities into all three arms during lab attacks (`.run/lab/wave1.log`, `.run/lab/demo.log`). Decision logic covered by 17 tests in `tests/test_hook.py`. Never run on a real host.

Files: `src/bantime/install.py` (`action_conf`, `jail_local`), `src/bantime/cli.py` (`cmd_hook`), `src/bantime/hook.py`, `src/bantime/watcher.py` (`_hook_server`), `src/bantime/gateway.py`, `src/bantime/identity.py`, `src/bantime/policy.py`, `src/bantime/nft.py`, `src/bantime/state.py`.

```mermaid
sequenceDiagram
    participant A as Attacker
    participant SSHD as sshd
    participant F2B as fail2ban sshd jail
    participant Hook as bantime hook ban
    participant W as Watcher (warm SDK client)
    participant SDK as Flagsmith SDK (local evaluation)
    participant NFT as nft table inet bantime
    participant DB as state.db
    A->>SSHD: failed passwords
    SSHD->>F2B: auth.log or journal lines
    F2B->>F2B: 5 failures within 10m
    F2B->>Hook: actionban runs bantime hook ban IP --jail sshd
    Hook->>W: JSON over /run/bantime/hook.sock
    W->>W: normalise IP, hash to ip:HASH and net24:HASH
    W->>W: trusted? fixed mode? (no)
    W->>SDK: identify: environment flags (kill switch off)
    W->>SDK: get_experiment_flag(policy flag, identity, traits)
    SDK-->>W: variant and JSON value, in_experiment true
    SDK->>SDK: queue exposure event for Flagsmith
    W->>NFT: add IP to ban4 or tarpit4 with timeout
    W->>DB: record exposure (identity, variant, first_exposed) and decision
    W-->>Hook: decision JSON (hash only)
    Hook-->>F2B: print one JSON line, exit 0
```

Steps:

1. sshd logs failed passwords. fail2ban's sshd jail counts them. At 5 failures within 10 minutes (the rendered jail), it runs the `bantime` action.
2. `bantime hook ban <ip>` tries the watcher's Unix socket first. If the watcher answers, the ban is handled inside the watcher with its warm SDK client.
3. The hook normalises the address (IPv4-mapped IPv6 becomes IPv4) and builds the identity `ip:<hash>` and the network hash `net24:<hash>`. On the A/A host both get the `aa/` prefix. On the net24 host the network hash is the identity.
4. It walks the decision chain: trusted, fixed, fallback, kill switch, Flagsmith. The first that applies wins.
5. For a normal offender it calls `get_experiment_flag` with traits `bt_host_group`, `bt_net_plain` and `bt_first_<flag>`. That call is the exposure: the SDK queues an exposure event for Flagsmith.
6. The JSON value is parsed (`ban` or `tarpit`, 1 second to 30 days, or `allow`). The duration is divided by `time_scale` (1.0 except in the lab).
7. nft gets one transaction: remove the address from both ban and tarpit sets, then add it to the target set with its own timeout. `allow` just removes it.
8. If the identity was enrolled, the exposure (identity, net hash, variant, policy, first exposure) is stored in `state.db`. Every decision is logged there too.
9. The hook prints one JSON line with the hashed identity, never the address.

Failure paths:

- Watcher not running or socket missing: the hook handles the ban in-process with a new SDK client and closes it before exit so the exposure is sent.
- No salt file: stock ban with nft alone, no enrolment.
- `state.db` cannot be opened: the ban still applies, nothing is recorded.
- Any Flagsmith problem: see flow 5.
- Flag missing, disabled or invalid, or no running experiment: stock ban or the plain flag value, nobody enrolled.
- nft fails to apply a non-stock policy: the hook applies the stock ban instead. If the stock ban itself fails, the error is raised.
- Trusted address: `allow`, never banned, never enrolled. It should not reach the hook at all, because the same list is in fail2ban `ignoreip`.
- Trusted /24 listed in Flagsmith: the `trusted-networks` override serves `{"mode": "allow"}`, so the address is released and not enrolled.

## 3. A later return

Run status: never run end to end on the current code. Host-side counting ran in the lab: lab run 12's last good probe showed edge-1 sending knock, guess and returned events. But that run's report step failed, and the only report that reached Flagsmith (lab run 11) ran on code from before the current at-most-once sender (inference in the fact sheet). The NFLOG thread and parser are unit-tested (it survives ENOBUFS, reports `FAILED` on other read errors, and a truncated message no longer raises); the socket's open and bind are only faked. The A/A watcher log shows it reading NFLOG group 7.

Files: `src/bantime/nft.py` (`bt_knock`), `src/bantime/nflog.py`, `src/bantime/logparse.py`, `src/bantime/watcher.py` (`Processor`, `Agent`), `src/bantime/outcomes.py`, `src/bantime/state.py`, `src/bantime/events.py`.

```mermaid
sequenceDiagram
    participant A as Attacker (exposed earlier)
    participant K as nft bt_knock (prerouting -160)
    participant W as Watcher
    participant DB as state.db
    participant S as EventSender
    participant FS as Flagsmith /api/v1/events
    A->>K: new SYN to port 22
    K->>W: NFLOG group 7: src, sport, dport
    W->>W: trusted? (no) hash to identity
    W->>W: dedupe on identity + source port, 180 s
    W->>DB: get exposure for identity
    alt not exposed on this host
        W->>W: hold in pending buffer, up to 900 s
    else exposed
        W->>W: events_for: knock, plus returned if at least the window after first exposure
        W->>DB: mark_returned (only the first time)
        W->>S: track knock (and returned)
        S->>FS: POST events batch with bantime_event_id
    end
    Note over K,W: the packet then goes on to the tarpit redirect, the ban drop or sshd
```

Steps:

1. Every new SYN to port 22 from a non-trusted source hits `bt_knock` at priority -160, before the tarpit redirect and the ban drop, and is logged to NFLOG group 7. The attempt counts the same whether it ends at sshd, a drop or the tarpit.
2. The watcher's NFLOG thread reads (source, source port, destination port). With `watcher.kernel_log` set, a kernel log line with prefix `bantime-knock` is parsed instead.
3. The sshd log thread (file tail or journal) parses "Failed password" and "keyboard-interactive" lines, including "message repeated N times", into guesses.
4. Knocks from the same identity and source port within 180 seconds count once, so SYN retransmits do not inflate counts.
5. The watcher looks up the identity's exposure in `state.db`. Attempts before the first exposure produce nothing.
6. A `guess` after exposure gives a `guess` event. A `knock` after exposure gives a `knock` event, plus `returned` if it arrived `return_window` (86400 real seconds, divided by `time_scale`) or more after first exposure and `returned` has not been sent yet. `mark_returned` in SQLite makes sure it is sent once per identity, even across restarts.
7. Events go to `EventSender`, which batches them and posts to `<base>/v1/events` every flush interval.

Failure paths:

- Identity not exposed on this host yet: the attempt waits in the pending buffer. Every second the housekeeping loop replays held attempts for identities the hook has since exposed here. After 900 seconds they are dropped. An attempt on a host that never exposes the identity is never counted.
- In local evaluation mode each host times the 24-hour window from its own first exposure, because traits are not stored.
- Kill switch on: events are counted as suppressed and not sent (flow 6).
- Event POST: connection refused, connect failure, or HTTP 429/502/503/504 puts the batch back for the next tick. A read timeout (60 seconds) drops the batch and never re-sends it, to avoid duplicates. Other errors drop it as rejected. All drops are counted in `event_delivery`.
- Buffer over `max_buffered_events` (50000): the oldest events are dropped and counted.
- A bad line or packet is logged and skipped; the recorder keeps running.
- SQLite "locked" or "busy": the shared connection retries. This was the cause of a captured crash in an earlier run (`.run/lab/dead/aa-bantime-watch.log`), fixed per the status notes.

## 4. The tarpit connection lifecycle

Run status: tests only for the listener (`tests/test_tarpit.py`, 3 tests). The tarpit ran in the lab: run 11's host stats record a tarpit peak of 6 open sockets on edge-2. The live cap probe in `lab/run.py failsafe` has no captured output.

Files: `src/bantime/tarpit.py`, `src/bantime/nft.py` (`bt_tarpit`, `bt_filter`), `src/bantime/install.py` (`bantime-tarpit` unit), `src/bantime/board_data.py`.

```mermaid
flowchart TD
    S["SYN to port 22 from an address in tarpit4"] --> K["bt_knock logs it to NFLOG (counted as a knock)"]
    K --> R["bt_tarpit: redirect to port 2222"]
    R --> F["bt_filter: port 2222 accepted only if DNAT'd or from lo"]
    F --> L["Tarpit accepts"]
    L --> C1{"open >= max_clients (1024, lowered to fit RLIMIT_NOFILE)?"}
    C1 -- yes --> X1["abort at once, rejected_full + 1"]
    C1 -- no --> C2{"this source already has 16 open?"}
    C2 -- yes --> X2["abort at once, rejected_per_source + 1"]
    C2 -- no --> H["SO_SNDBUF 1, open + 1, peak updated"]
    H --> D["sleep delay (10 s), send one random line that never starts with SSH-"]
    D --> W{"write ok?"}
    W -- yes --> D
    W -- no --> Z["close: open - 1, held seconds added"]
    T["nft element timeout expires"] -.-> N["next SYN goes to sshd as normal"]
```

Steps:

1. An address in the tarpit arm sits in `tarpit4` or `tarpit6` with a timeout (86400 real seconds for the `tarpit` arm).
2. Its SYN is counted by `bt_knock`, then redirected from port 22 to 2222 in NAT prerouting.
3. `bt_filter` accepts port 2222 only for redirected connections or loopback, and drops direct connections.
4. The tarpit applies its caps, then drips one random line every `delay` seconds. SSH clients accept lines before the version string, so a client waiting for the banner is stuck.
5. On a short loop the tarpit writes counters (open, peak, accepted, rejected, held seconds, bytes) to `tarpit.json` next to the watcher status file. It never writes addresses. The watcher and board read this as host-side cost.
6. When the nft element expires, new SYNs go to sshd again. A connection already held stays until the client gives up.

Failure paths:

- Too many connections in total or from one source: aborted at once, counted.
- The tarpit process is down: redirected connections fail. Inference: the attacker sees a refused or dead connection on port 22, which still counts as a knock.
- The nft table is removed while the tarpit runs: inference, port 2222 is then open to direct connections.
- The status file cannot be written: a warning, the tarpit keeps running.

## 5. Flagsmith unreachable

Run status: tests only (`tests/test_hook.py`: Flagsmith unreachable, flag error, no gateway, nft failure fallback). `lab/run.py failsafe` has no captured output. The status notes say a probe saw "Flagsmith timeout -> stock ban not enrolled", with no saved output.

Files: `src/bantime/hook.py` (`decide`), `src/bantime/gateway.py` (`identify`, `document_loaded`), `src/bantime/events.py`, `src/bantime/watcher.py` (`_killswitch_loop`), `src/bantime/cli.py` (hidden `hook --flagsmith-url`), `lab/run.py` (`failsafe`).

```mermaid
flowchart TD
    B["fail2ban: ban IP"] --> M{"Local evaluation and the environment document already loaded?"}
    M -- yes --> L["Decide from the cached document: enrol and apply the arm as usual"]
    L --> E["Exposure and events queued; delivery fails while Flagsmith is down"]
    E --> E2["EventSender retries refused or connect failures; drops on read timeout"]
    M -->|"no (never loaded, or remote mode and the call fails)"| X["Exception in identify or experiment_flag"]
    X --> SB["Stock ban: policy.default_seconds (600), enrolled false, source fallback"]
    SB --> NFT["nft: add to ban set with timeout"]
    NFT --> OK["Log the decision; nothing sent to Flagsmith"]
```

Steps:

1. In local mode, the SDK holds the environment document and refreshes it every 10 seconds in the background. If Flagsmith goes away after a document has loaded, hosts keep deciding from the last document they fetched. They keep enrolling and applying arms. `README.md` says this and the code matches. `docs/DEPLOY.md` says hosts "enrol nobody until it is back", which is wrong.
2. If the document was never loaded (for example the host started while Flagsmith was down), `identify` raises and the hook gives the stock ban, not enrolled, with `source: fallback`.
3. In remote mode, any failed call gives the same stock ban.
4. The watcher's kill-switch poll fails and keeps the last known state.

Failure paths and side effects:

- Inference: exposures queued while Flagsmith is down may be dropped by the SDK after its 3 attempts. A host can then apply a treatment arm that Flagsmith never records as an exposure.
- Custom events: connection refused is retried on the next tick; read timeouts drop the batch.
- The lab check: `bantime hook ban <test address> --flagsmith-url <dead address>` on edge-1 forces the in-process path against a dead address, then checks the decision is `fallback`, `ban`, 600, not enrolled, and that the address is in `ban4`.

## 6. The kill switch

Run status: tests only (`test_kill_switch_means_stock_ban_and_no_exposure`, `test_kill_switch_revert`, `test_kill_switch_suppresses_events`). The live lab test (`tests/test_lab_integration.py`) is skipped and `lab/run.py killswitch` has no captured output. Never run end to end.

Files: `src/bantime/cli.py` (`cmd_killswitch`), `src/bantime/admin.py` (`set_enabled`), `src/bantime/watcher.py` (`_killswitch_loop`, `Processor._emit`), `src/bantime/nft.py` (`revert_to_default`), `src/bantime/hook.py`.

```mermaid
sequenceDiagram
    actor Owner
    participant FS as Flagsmith
    participant W as Watcher (every host)
    participant NFT as nft sets
    participant H as Hook
    Owner->>FS: bantime killswitch on (environment flag bantime_kill_switch enabled)
    loop every 5 s
        W->>FS: environment flag bantime_kill_switch (local document)
    end
    W->>W: on, and not already killed
    W->>NFT: every tarpit element becomes a ban, capped at the default
    W->>NFT: every ban longer than the default is cut to the default
    W->>W: killed = true: events suppressed
    H->>FS: next ban: identify sees the kill switch on
    H->>NFT: stock ban, enrolled false, source killswitch
    Owner->>FS: bantime killswitch off
    W->>W: killed = false: experiment resumes
```

Steps:

1. The owner runs `bantime killswitch on` (organisation key). It sets the environment-level state of `bantime_kill_switch`. `status` prints ON or off.
2. Each watcher polls the flag every 5 seconds. In local mode the value comes from the cached document, which refreshes every 10 seconds, so the switch reaches hosts within about one refresh plus one poll (inference).
3. On the switch to on, the watcher reverts nft in place: tarpitted addresses become bans for the smaller of their remaining time and the default; bans longer than the default are cut to it.
4. Events are counted as suppressed and not sent.
5. New bans: the hook sees the kill switch and applies the stock ban, enrolling nobody.
6. `bantime killswitch off` resumes normal behaviour on every host. Addresses already reverted stay on their stock bans until those expire.

Failure paths:

- The poll fails: the watcher keeps the last known state and records the error in its status.
- Flagsmith down: the kill switch cannot be flipped through Flagsmith. The fallback is console access to each host (`bantime firewall remove`, or stopping the units).
- The Flagsmith experiment is not paused. It keeps running and simply stops receiving data.

## 7. The A/A experiment

Run status: never run end to end. The experiment was created and started in the lab ("bantime aa lab run 11/12"). The only captured report shows "Collecting data" with 47 and 58 identities (the control's 47 is under the 50-per-arm floor) and 2 and 3 returns (under the 5-conversion floor). No A/A result has ever been computed.

Files: `src/bantime/provision.py` (`SPECS["aa"]`), `src/bantime/hook.py` (`make_identity`), `src/bantime/results.py` (`aa_status`), `src/bantime/cli.py` (`cmd_aa`), `lab/docker-compose.yml` (`edge-aa`).

```mermaid
flowchart LR
    I["init on the A/A host: --flag bantime_ssh_offender_policy_aa --namespace aa"] --> B["Ban on that host"]
    B --> ID["Identity aa/ip:HASH"]
    ID --> X["Experiment on the A/A flag: control (600 s ban) vs ban_10m_b (600 s ban), 50/50"]
    X --> EV["knock, guess, returned events under aa/ identities"]
    EV --> R["Flagsmith results for the A/A experiment"]
    R --> AA["bantime aa, the report and the board quote it with no verdict"]
```

Steps:

1. `bantime setup` creates `bantime_ssh_offender_policy_aa` with control and `ban_10m_b`, both 600-second bans, and its experiment at 50/50.
2. One host is installed with `--flag bantime_ssh_offender_policy_aa --namespace aa`. Its identities are `aa/ip:<hash>`, so they can never join to the main experiment.
3. Bans and events flow as in flows 2 and 3.
4. `bantime aa [--refresh]` prints the A/A experiment's markdown and a status text: "missing", "collecting" (no inference yet), or the numbers as Flagsmith reports them, with no verdict.
5. The plan is to show this before the main result as the noise floor.

Failure paths:

- No A/A experiment in Flagsmith: `bantime aa` errors and points at `bantime setup`.
- Under the floor: Flagsmith returns null inference and every surface shows "collecting data".
- The A/A host must not also run the main flag. One active experiment per flag is a Flagsmith rule, and the namespace keeps the identities apart.

## 8. The /24 experiment

Run status: never run end to end at a useful size. In lab run 11 the net24 experiment had 24 identities (8/7/9), so no inference. The host-side grouping logic is tested (`test_state_independence_counts`, `test_net24_unit_groups_neighbours`).

Files: `src/bantime/identity.py` (`net_identity`, `identity_for`), `src/bantime/config.py` (`experiment.unit`), `src/bantime/state.py` (`net_groups`), `src/bantime/board_data.py` (`independence`), `src/bantime/cli.py` (`cmd_independence`), `src/bantime/provision.py` (`SPECS["net24"]`), `lab/docker-compose.yml` (`edge-net`).

```mermaid
flowchart TD
    subgraph perip ["Per-IP hosts"]
        A1["ban: identity ip:HASH, net hash stored beside it"] --> G["bantime independence: exposed identities grouped by /24 hash"]
        G --> O1["distinct /24s, largest /24, in host status and the report"]
    end
    subgraph net24 ["Net24 host"]
        B1["init --unit net24 --flag bantime_ssh_offender_policy_net24"] --> B2["ban: identity net24:HASH (the /24, or /64 for IPv6)"]
        B2 --> B3["every address in that /24 shares one arm"]
        B3 --> B4["Flagsmith results for the net24 experiment"]
    end
    O1 --> C["Shown side by side with the per-IP result"]
    B4 --> C
```

Steps:

1. Every exposure on a per-IP host also stores the salted /24 hash. `bantime independence [--json]` reads `state.db` and reports how many exposed identities share a /24. The watcher's status and the report include the same block (distinct /24s, largest /24).
2. A separate host runs with `--unit net24` on `bantime_ssh_offender_policy_net24`, which has the same three arms as the main flag. There the /24 hash is the Flagsmith identity, so a whole /24 gets one arm and counts as one unit.
3. Its result is meant to be shown beside the per-IP result.

Failure paths:

- `bantime independence` creates the `state.db` directories if they do not exist.
- Inference: with few /24s the net24 experiment fills slowly, because many addresses collapse into one identity. Run 11 shows this.
- The engine has no cluster-robust errors; this check shows the problem rather than fixing it.

## 9. Results refresh and the board

Run status: never run end to end. The server, snapshot mode and payload scrubbing are unit-tested (`tests/test_report_board.py`). The lab board container started (captured in `up.log`); no saved output shows it serving data. No public deployment exists.

Two modes: live (built from Flagsmith with the organisation key) and snapshot (`bantime board --snapshot PATH` serves a `board.json` written by `bantime report`, needs no key, and re-reads the file when it changes). In both, any string in the payload that looks like an IPv4 or IPv6 address or a key is replaced by `[redacted]` before it is served. The payload contract is `docs/board-payload.md`.

Files: `src/bantime/board.py`, `src/bantime/results.py` (`fetch`, `aa_status`), `src/bantime/admin.py` (`refresh`, `computed`, `wait_computed`), `src/bantime/board_data.py`, `src/bantime/board_static/`, `deploy/board/Dockerfile`, `deploy/flagsmith/docker-compose.yml`.

```mermaid
sequenceDiagram
    actor Viewer
    participant B as bantime board (:8150)
    participant FS as Flagsmith admin API
    participant H as Host status endpoints (:9922)
    Viewer->>B: GET /
    B-->>Viewer: index.html, board.js, board.css (CSP headers)
    Viewer->>B: GET /api/board
    alt cache younger than 30 s
        B-->>Viewer: cached JSON
    else rebuild
        opt refresh_every set and 300 s or more since the last refresh
            B->>FS: POST exposures/refresh and results/refresh
            B->>FS: wait until as_of moves
        end
        B->>FS: GET results and exposures for main, aa, net24
        B->>H: GET host stats (labelled host-side)
        B-->>Viewer: experiments, A/A status, hosts, tarpit sockets
    end
```

Steps:

1. `bantime board --hosts URL ... --refresh-every N` starts the server. It needs an organisation key (`--api-key` or `BANTIME_ADMIN_KEY`), which stays on the server.
2. `/api/board` rebuilds at most every 30 seconds. If `refresh_every` is set, it asks Flagsmith to recompute exposures and results, at most every 300 seconds. The deploy compose sets 900.
3. All statistics (identities, lift, interval, chance to win) come from Flagsmith's `results` and `exposures` endpoints. Host status adds per-host counts and the tarpit's open and peak sockets, labelled host-side.
4. The JSON never contains a key or an address. No winner label is shown; null inference shows as "collecting data".

Failure paths:

- Flagsmith unreachable during a rebuild: the board keeps the last good data and adds an error message saying so.
- A host status endpoint unreachable: that host is shown as unreachable and left out of the tarpit totals.
- `refresh_every` at its default of 0: the board never asks Flagsmith to recompute, so numbers only move when something else refreshes them.
- A refresh can return 400 or 429 (tolerated). If `as_of` does not move in time, the numbers may be stale.
- Exposure: the board binds `0.0.0.0:8150` by default and, in live mode, holds an admin-level key.
- Snapshot file missing at start: `board` exits with a hint to run `bantime report`; unreadable later: the last good data with an error message.

## 10. `bantime report`

Run status: never run end to end on the current code. One successful captured run (lab run 11) refreshed all three experiments, saw `as_of` move, and updated the README's `results-lab` block, but it ran on older event code. Lab run 12's report step failed with `ConnectionRefusedError` on `localhost:8000`. Shaping and README replacement are tested (`test_shape_and_report_copy_flagsmith_numbers`, `test_readme_block_replacement`), and so are reconciliation and the written outputs (`tests/test_report_board.py`).

Files: `src/bantime/cli.py` (`cmd_report`), `src/bantime/results.py`, `src/bantime/report.py`, `src/bantime/admin.py`.

```mermaid
sequenceDiagram
    actor Owner
    participant R as bantime report
    participant FS as Flagsmith admin API
    participant H as Host stats URLs or hosts file
    participant Out as report.md, report.json, README.md
    Owner->>R: bantime report --refresh --label "live traffic" --hosts URL --update-readme README.md
    loop main, aa, net24
        R->>FS: find flag, latest experiment, experiment detail
        R->>FS: GET results and exposures (as_of before)
        R->>FS: POST exposures/refresh and results/refresh
        R->>FS: poll until as_of moves (up to --wait, 90 s)
        R->>FS: GET results and exposures
    end
    R->>H: GET host stats
    R->>Out: write report.json and report.md
    R->>Out: replace the block between bantime:results-live markers
```

Steps:

1. The report finds each policy flag's latest experiment.
2. With `--refresh` it records `as_of`, asks Flagsmith to recompute exposures and results, and waits until `as_of` moves.
3. It reshapes Flagsmith's payload per experiment and per metric. It computes nothing beyond sum/n per arm.
4. It adds host stats from `--hosts` URLs or `--hosts-file`.
5. It reconciles each experiment: per metric and arm, Flagsmith's event sum beside what the hosts say they sent (per-arm host counts, plus one all-arms row from the hosts' delivery counters), flagged when abs(diff) > max(2, 1 % of the host count). With a host unreachable the row is marked unknown.
6. It writes `report.md`, `report.json`, `board.json` (the board payload in snapshot mode, scrubbed) and `share-card.svg` (1200x630) to `--out` (default `.run/report`), prints the markdown (or with `--table` only the blog-ready results table), and with `--update-readme` replaces the README block. The block is `results-lab` if the label contains "lab", otherwise `results-live`, unless `--block` says otherwise.

Failure paths:

- Flagsmith unreachable: the command fails (what happened in lab run 12).
- `as_of` did not move within the wait: it says the numbers may be stale and carries on.
- A host stats URL unreachable: a warning; the host is kept as unreachable (no URL) so reconciliation marks its rows unknown instead of passing them (run 11's report, on older code, is missing edge-1).
- No markers in the README: a warning, nothing replaced.
- Experiments still in `created` have no results, so they show without numbers.
- Known problem: the README's lab block today is run 11's output (on the old event sender), with the inflated Count metrics left out by hand; a re-run of `report --update-readme` on run 11 would put them back. Regenerate it from a new run before quoting anything.

## 11. Shipping the winner

Run status: never run end to end. The write-and-diff path ran for the fact sheet (`bantime ship --policy '{"mode":"ban","seconds":86400}' --root <tmp> --no-commit --no-reload`: diff `bantime 600 -> 86400`, second run "already shipped: no change") and is tested (`test_ship_writes_reviewable_diff`, `test_ship_tarpit_fixed`). Reading the rolled-out value from Flagsmith, the git commit and `lab/run.py ship` have no captured output.

Files: `src/bantime/ship.py`, `src/bantime/install.py` (`jail_local`), `src/bantime/cli.py` (`cmd_ship`), `src/bantime/admin.py` (`transition`), `lab/run.py` (`ship`).

```mermaid
sequenceDiagram
    actor Person
    participant FS as Flagsmith
    participant S as bantime ship (on a host)
    participant Files as /etc/fail2ban and /etc/bantime
    participant F2B as fail2ban
    Person->>FS: complete experiment, rollout_decision variant, rollout_variant OPTION_ID
    FS->>FS: environment default serves that option to everyone, rollout override deleted
    S->>FS: get_identity_flags(bantime/ship-probe, bt_host_group, transient)
    FS-->>S: served value, not in an experiment
    S->>S: plan jail.d/bantime.local and the config in use (from the file on disk)
    S-->>Person: unified diff
    S->>Files: write both files
    opt jail dir is inside a git repo (/etc/fail2ban/.git or /etc/.git)
        S->>Files: git add and commit only the files ship wrote
    end
    S->>F2B: fail2ban-client reload sshd
```

Steps:

1. A person ends the experiment in Flagsmith with `complete` and a rollout decision. In the API that is `{"rollout_decision": "variant", "rollout_variant": <option id>}` (the option id, not its key), or `control`, or `disable`. Flagsmith sets the environment default so everyone is served that option, and deletes the rollout override (field guide, the Complete section).
2. Optionally, a staged rollout uses a segment override on `production-servers` instead. This has never been exercised, and the segment matches every host left on the default group `production`, so it stages anything only if some hosts get another `--host-group`.
3. On each host, `bantime ship` evaluates the flag with a transient probe identity carrying the host's `bt_host_group`. It reads what that identity is served, which is the reliable way: after `complete`, the default's `value` field still holds the control value.
4. It refuses if the probe is still in a running experiment or the flag is disabled.
5. It writes `/etc/fail2ban/jail.d/bantime.local` (with a "shipped" comment and the new `bantime`) and the config file the host loaded (`--config` / `$BANTIME_CONFIG`, else `/etc/bantime/bantime.toml`), starting from the file on disk so `BANTIME_ENV_KEY` and `BANTIME_FLAGSMITH_URL` overrides are never written into it. A ban winner also becomes `policy.default_seconds`, the fallback ban. With `--fixed` the config switches to `mode = "fixed"` and the host stops asking Flagsmith.
6. It prints the diff, finds the git repository from the jail directory (`/etc/fail2ban/.git`, or etckeeper's `/etc/.git`), stages and commits only `jail.d/bantime.local` plus the config when it is in the same repository, and reloads the sshd jail.
7. `--policy JSON` skips step 3 and ships the given value.

Failure paths:

- Flag missing, disabled, or still in a running experiment: `ship` exits with a message.
- No change since the last ship: "already shipped: no change".
- Jail file not in any git repository: written, not committed.
- With `/etc/fail2ban/.git` the config in `/etc/bantime` is outside the repository and is not committed; with etckeeper both files go into one commit. Other pending changes are never staged.
- Commit fails: the files are written and `ship` prints the git error.
- `fail2ban-client` missing: no reload, no error.
- Inference: in local mode, hosts already serve the rolled-out value from the next document refresh, before `ship` runs. `ship` makes it permanent in fail2ban's own config.
- The lab version (`lab/run.py ship --variant ban_24h`) completes the main experiment with that variant, runs `bantime ship` on edge-1 and prints `git log` in `edge-1:/etc/fail2ban`.

## 12. The lab run end to end

Run status: never run end to end on the current code. Lab run 11 completed with a report, on older event code. Lab run 12 (the latest `demo --update-readme`) ran both attack waves, then failed at the report step with connection refused on `localhost:8000`, so it produced no report and did not touch the README. Earlier captured runs include an `attack` that died on a 20-second `docker compose exec` timeout and an A/A watcher crash on "database is locked". `failsafe`, `killswitch`, `ship` and `pytest -m lab` have no captured output. `planted` has never been run.

Files: `lab/run.py`, `lab/docker-compose.yml`, `lab/server/Dockerfile`, `lab/server/entrypoint.sh`, `lab/attacker/bots.py`, `tests/test_lab_integration.py`, plus every host module.

```mermaid
flowchart TD
    P["prepare: complete running lab experiments (rolled back to control), kill switch off"] --> SU["run_setup with --start: fresh 'lab run N' experiments, one trusted /24"]
    SU --> ENV["write lab/hosts.env (URL, server key, salt, time scale) and lab/.env (time scale, attack seconds, project, environment; no key)"]
    ENV --> BLD["docker build server and attacker images"]
    BLD --> UP["compose up edge-1, edge-2, edge-aa, edge-net, board"]
    UP --> HC{"all healthy before the timeout? hook socket, fail2ban ping, document loaded"}
    HC -- no --> FAIL1["print logs, stop"]
    HC -- yes --> ATT["attack wave N: scanners, returners, workers, admin; addresses shifted by wave*50"]
    ATT --> POLL["poll edge-1 stats on :9922 (enrolled per arm, events sent)"]
    POLL --> DONE{"bots finished or attack time plus a grace period passed?"}
    DONE -- no --> POLL
    DONE -- yes --> NEXT{"more waves? (default 2)"}
    NEXT -- yes --> ATT
    NEXT -- no --> REP["report: collect host stats, bantime report --refresh with a long wait, update README results-lab"]
    REP --> RAW["save Flagsmith's raw main results to .run/lab/flagsmith-main-raw.json"]
```

Steps:

1. `uv sync`, set `BANTIME_ADMIN_KEY` to the bantime organisation key on the shared lab Flagsmith, then `uv run python lab/run.py demo --update-readme`.
2. `prepare` completes any running lab experiments, turns the kill switch off, runs setup with `--start` under a new "lab run N" label, and writes `lab/hosts.env` and `lab/.env`.
3. `up` builds the images and starts four servers and the board. Each server runs `bantime init` (the real installer, `--no-systemd`), puts `/etc/fail2ban` under git, and starts the tarpit, watcher, fail2ban and sshd. It waits until every server reports healthy.
4. `attack` starts the bot containers for `--attack-seconds` (480 by default). Time is compressed by `time_scale` 360: one real hour is 10 seconds and the 24-hour window is 240 seconds. While it runs it prints edge-1's enrolment and events at intervals.
5. `demo` runs two waves by default, then `report`.
6. `report` collects host stats, runs `bantime report` with a long wait, updates the README's `results-lab` block and saves Flagsmith's raw results.
7. Other commands: `failsafe` (flow 5 and the tarpit cap probe), `killswitch on|off|status`, `ship --variant ban_24h`, `status`, `down`, and `planted` (step 8).
8. `planted` is the positive control. It stops the other bots, runs `prepare` on its own Flagsmith environment (`BT_PLANTED_ENVIRONMENT`, default `Planted`) with only the main experiment, starts `edge-1` and `edge-2` without the board, runs only the `reactive` bots for `--planted-seconds` (`BT_PLANTED_SECONDS`, default 600), and reports with the label PLANTED into `.run/lab/planted/`, never into the README. Each reactive address decides whether to return only from what it sees on the wire: DROPPED (connect timed out), STUCK (connected, no SSH handshake) or OPEN (sshd answered or the port refused). It leaves after an unbroken DROPPED run spanning 2 lab hours or 0.5 lab hours STUCK; 20 % of addresses always return. Run `up` afterwards to return to the main lab environment. It has not been run. `BANTIME_LAB=1 uv run pytest -m lab` runs the six integration tests against the running lab.

Failure paths:

- Flagsmith not answering: servers never become healthy (the health check needs the environment document loaded), and `up` stops after its timeout.
- A server container stops: `up` prints its last log lines and exits.
- A heavily loaded machine can starve sshd so bots never reach 5 failures (status notes). Lower `BT_BOT_CONCURRENCY`.
- The stats probe can read empty (`enrolled 0 {}`, seen twice in `wave1.log`) or time out.
- Report step fails if Flagsmith is down at the end (lab run 12).
- A host failing the stats probe (now retried with a longer timeout) no longer aborts the report: the report goes on and its note names the hosts whose counts are missing.
- Security: `lab/run.py` now passes the admin key to child processes and the board container only through `BANTIME_ADMIN_KEY`, never on a command line or in `lab/.env`. A traceback in `.run/lab/demo.log` from an earlier run holds the full key in plain text. Rotate it and do not share `.run/`.
- Everything the lab produces is LAB SIMULATION (planted runs: PLANTED). The main cohorts do not react to their arm, so lab results show the pipeline works and nothing about real attackers; only the reactive cohort reacts, by construction.
