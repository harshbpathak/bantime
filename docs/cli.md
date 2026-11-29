# CLI reference

Every Bantime command and its options, moved here from the [README](../README.md).

`bantime [--version] [--config CONFIG] <command>`. `--config` defaults to `$BANTIME_CONFIG` or
`/etc/bantime/bantime.toml`. `--version` prints `bantime 0.1.0`.

### Host commands

| Command | What it does | Options (defaults) |
|---|---|---|
| `init` | Writes config, salt, nft file, fail2ban action, jail and `fail2ban.d`, three systemd units; trusts `$SSH_CLIENT`/`$SSH_CONNECTION`; on a real host loads nft, enables the units and restarts fail2ban. Needs `--root` on non-POSIX systems. | `--flagsmith-url` (required, `/api/v1/` appended), `--env-key` (required, server-side), `--flag bantime_ssh_offender_policy`, `--unit ip` (`ip` or `net24`), `--namespace ""`, `--host-group production`, `--trusted CIDR` (repeatable), `--salt VALUE` (visible in the process list) or `--salt-file PATH` (mode must not be readable or writable by every user; installed to `/etc/bantime/salt`); the two are mutually exclusive; with neither, an installed salt is kept, else one is generated; a different salt given over an installed one replaces it with a warning, `--auth-log` (auto: `/var/log/auth.log`, `/var/log/secure`, else `journal`), `--kernel-log FILE` (knocks from the kernel log instead of NFLOG), `--time-scale 1.0` (lab only), `--tarpit-delay 10.0`, `--request-timeout 5.0`, `--stats-bind 127.0.0.1:9922`, `--root DIR` (render only), `--no-systemd`, `--no-trust-ssh-client` |
| `hook ban\|unban <ip>` | Called by fail2ban. `ban` tries the watcher socket, else decides in-process; prints one JSON line with hashes only. `unban` does nothing. | `--jail sshd` (accepted, unused), `--in-process` |
| `tarpit` | Runs the tarpit listener (`[tarpit]` config). | none |
| `watch` | Runs the recorder, kill-switch poll, status endpoint and hook socket. | none |
| `firewall apply\|remove\|show` | Loads the `inet bantime` table (keeping live bans), deletes it, or prints it. | none |
| `release <ip>` | Removes one address from the ban and tarpit sets. | none |
| `status` | Arms, events sent and dropped, tarpit sockets, kill switch, from the watcher's status file; a config-only view when the watcher is not running. | `--json` |
| `independence` | How many exposed identities share a /24, from `state.db`. | `--json` |
| `doctor` | Checks config, salt, SSH-client trust, the nft table, the fail2ban jail action, the tarpit port, watcher freshness, Flagsmith reachability and flag value, and the kill switch; exit 1 on any failure. | none |
| `ship` | Mirrors the value the flag now serves (or `--policy`) into `jail.d/bantime.local` and the config file in use (`--config` / `$BANTIME_CONFIG`, never writing env overrides into it), prints the diff, commits only those files (the config only when it is in the same repository) if the jail file is in a git repository (`/etc/fail2ban/.git` or etckeeper's `/etc/.git`), reloads the sshd jail. Refuses while this host's probe identity is still in a running experiment or the flag is disabled. | `--fixed` (stop asking Flagsmith), `--policy JSON`, `--no-commit`, `--no-reload` |

### Owner commands (organisation API key)

Shared options: `--flagsmith-url` (`$BANTIME_FLAGSMITH_URL` or `http://localhost:8000`),
`--api-key` (`$BANTIME_ADMIN_KEY`), `--project` (`$BANTIME_PROJECT` or `bantime`),
`--environment` (`$BANTIME_ENVIRONMENT` or `Production`).

| Command | What it does | Options (defaults) |
|---|---|---|
| `setup` | Creates or finds everything in [Flagsmith setup](../README.md#flagsmith-setup); optionally starts the experiments; prints the host `init` line. Safe to re-run. | `--trusted CIDR` (repeatable, needs `--salt-file`), `--salt-file`, `--start`, `--label` (experiment name suffix), `--only main\|aa\|net24` (repeatable, default all), `--write-json FILE` (keys and ids; private) |
| `report` | Fetches results from Flagsmith; reconciles Flagsmith's event sums with what the hosts sent; writes `report.md`, `report.json`, `board.json` (the board payload, for `board --snapshot`) and `share-card.svg` (1200x630); optionally replaces the README results block. | `--table` (print only the blog-ready results table), `--refresh`, `--wait 90`, `--label "live traffic"`, `--note`, `--hosts URL` (repeatable), `--hosts-file`, `--out .run/report`, `--update-readme PATH`, `--block results-live\|results-lab` (default `results-lab` when the label contains "lab") |
| `aa` | Prints the A/A experiment and its status line. | `--refresh` |
| `killswitch on\|off\|status` | Sets or reads `bantime_kill_switch` for the environment. | none |
| `board` | Serves the results board, live from Flagsmith with the organisation key, or from a `board.json` with no key. Payload contract: `docs/board-payload.md`. | `--snapshot PATH` (serve a `board.json` written by `report`; re-read when it changes), `--hosts URL` (repeatable), `--label live`, `--note`, `--refresh-every 0` (minimum 300 s when set), `--port 8150`, `--bind 0.0.0.0` |
