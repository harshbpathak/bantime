# Running Bantime on real servers

This is the exact sequence for a real run: one box for Flagsmith and the board, plus a few
small hosts in different regions that attackers will find on their own. Budget about an
hour for the first host and ten minutes for each one after it.

## What you need

- One box for Flagsmith (2 GB RAM is enough) and one or more public VPS hosts running
  Debian 12 or Ubuntu 22.04+, each with sshd on port 22, `fail2ban`, `nftables` and Python 3.11+.
- **Console access to every host** from your provider's web panel. If a rule ever blocks
  you, the console still works. Check that you can log in through it before you start.
- A domain (or two subdomains) if you want HTTPS for Flagsmith and the public board.

Plan the layout:

| Host | Flag | Extra `init` flags | Purpose |
|---|---|---|---|
| 2 to 4 hosts | `bantime_ssh_offender_policy` | (none) | the main experiment |
| 1 host | `bantime_ssh_offender_policy_aa` | `--namespace aa` | the A/A run |
| 1 host | `bantime_ssh_offender_policy_net24` | `--unit net24` | the /24 independence check |

## 1. Check your provider's terms first

The tarpit holds inbound connections open and sends a few bytes every ten seconds. It sends
no traffic you did not receive and scans nobody, but some providers restrict honeypots or
"tarpits", and some cap open connections per VM. For each provider:

1. Open its acceptable use policy and terms of service. Search for "tarpit", "honeypot",
   "deception", "connection limit", "resource" and "abuse".
2. If anything is unclear, ask support in writing: "I want to run an SSH tarpit (endlessh
   style) on my own VM that holds inbound connections from attackers. Is that allowed?"
3. Keep the answer. If a provider says no, run only the two ban arms there: give that host
   its own flag without the `tarpit` variation, or leave it out of the fleet.

Bantime caps the tarpit (1,024 connections in total and 16 per source address by default,
lowered automatically to fit the file-descriptor limit), so it cannot exhaust the host.

## 2. Flagsmith and the board

On the Flagsmith box:

```sh
git clone <this repository> bantime && cd bantime/deploy/flagsmith
cp .env.example .env          # fill in every CHANGE ME
docker compose up -d          # Flagsmith on 127.0.0.1:8000, board on 127.0.0.1:8150
docker compose --profile tls up -d   # optional: Caddy with HTTPS for both domains
```

Open Flagsmith, create your account and organisation, then create an organisation API key
(Organisation settings, API keys). On your laptop, from a checkout of this repository:

```sh
uv sync
export BANTIME_FLAGSMITH_URL=https://flags.example.com
export BANTIME_ADMIN_KEY=<organisation API key>
uv run python -c "from bantime.identity import write_salt; write_salt('fleet.salt')"
uv run bantime setup --project bantime --environment Production \
    --trusted <your home or office IP>/32 --trusted <your CI runner range> \
    --salt-file fleet.salt --write-json bantime-keys.json
```

`fleet.salt` is the secret that turns addresses into hashes. Every host needs the same one,
and it never goes to Flagsmith. Keep it and `bantime-keys.json` private.

Put the same organisation key into `BANTIME_BOARD_KEY` in `deploy/flagsmith/.env` and run
`docker compose up -d board` again.

## 3. Each host

Through SSH (keep the provider console open in another tab):

```sh
# The package is not published yet and the name "bantime" on PyPI is unchecked. Set PKG to
# whatever it is published as, or to the repository: PKG="git+https://github.com/<owner>/bantime"
PKG=bantime
sudo apt install -y fail2ban nftables python3-venv
sudo python3 -m venv /opt/bantime
sudo /opt/bantime/bin/pip install "$PKG"
sudo ln -s /opt/bantime/bin/bantime /usr/local/bin/bantime
sudo bantime init \
    --flagsmith-url https://flags.example.com \
    --env-key <server_side_key from bantime-keys.json> \
    --salt "$(cat fleet.salt)" \
    --trusted <your home or office IP>/32
sudo bantime doctor
```

`init` adds the address you are connected from to the trusted list, so you cannot ban
yourself. It prints that address; check that it is right. `doctor` must end with
"all checks passed".

For the A/A host add `--flag bantime_ssh_offender_policy_aa --namespace aa`. For the /24 host
add `--flag bantime_ssh_offender_policy_net24 --unit net24`.

## 4. Start

From your laptop, once every host passes `doctor` and the trusted networks are right:

```sh
uv run bantime setup --project bantime --environment Production --start \
    --trusted <same list as before> --salt-file fleet.salt
```

Each host's `bantime status` shows enrolments by arm. `bantime report --refresh` and the board
show what Flagsmith computes. Flagsmith refreshes results at most once every five minutes per
experiment.

Only attackers first exposed at least 24 hours before you read the result can count as
"returned". Start as early as you can.

## If something goes wrong

| Problem | Do this |
|---|---|
| Stop the experiment everywhere | `bantime killswitch on` (or turn on `bantime_kill_switch` in Flagsmith). Within 15 seconds every host moves tarpitted addresses to a plain 10-minute ban, caps longer bans at 10 minutes, and enrols nobody. |
| Locked out of one host | Provider console, then `sudo bantime firewall remove` (removes every Bantime rule) or `sudo bantime release <your IP>`. Bans also expire on their own. |
| Flagsmith down | Nothing to do: hosts fall back to fail2ban's stock 10-minute ban and enrol nobody until it is back. |
| Remove Bantime | `sudo systemctl disable --now bantime-watch bantime-tarpit bantime-firewall`, delete `/etc/fail2ban/jail.d/bantime.local` and `action.d/bantime.conf`, restart fail2ban. |

## Ending the run and shipping the winner

1. In Flagsmith, open the main experiment, read the result and choose **Complete**, rolling
   out the arm you pick (or control if it is inconclusive). For a staged rollout, first add a
   segment override for `production-servers` with the winning value.
2. On each host: `sudo bantime ship`. It reads what the flag now serves, writes the change into
   `/etc/fail2ban/jail.d/bantime.local` and `/etc/bantime/bantime.toml`, shows the diff, and
   commits it if `/etc/fail2ban` is a git repository (`etckeeper` makes it one).
3. `bantime report --refresh --update-readme README.md` regenerates the README numbers.

## Privacy and retention

- Flagsmith only receives `ip:<hash>` and `net24:<hash>` identities (HMAC-SHA256 with the
  fleet salt, truncated to 128 bits) and three traits: the host group, the hashed /24 and the
  first-exposure time.
- Raw addresses stay on each host in fail2ban's database (purged after `privacy.retention`,
  three days by default, through `dbpurgeage`), in the nftables sets (each element expires
  with its ban) and in the system logs (your normal log rotation).
- After the run, delete the project's identities in Flagsmith and the hosts'
  `/var/lib/bantime/state.db`.
