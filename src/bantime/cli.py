"""bantime command line.

Host commands (run on each protected server, as root):
  init       install: config, salt, nftables table, fail2ban action + jail, systemd units
  hook       called by fail2ban: `bantime hook ban <ip>`
  tarpit     run the tarpit listener
  watch      run the event recorder (knock, guess, returned) and kill-switch watcher
  firewall   apply / remove / show the nftables table
  release    lift the ban or tarpit on one address
  status     what this host is doing (arms, events, tarpit, kill switch)
  doctor     check this host end to end and say what to fix
  ship       mirror the rolled-out winner into jail.local (and commit it)
  independence  how many exposed identities share a /24 on this host

Owner commands (run anywhere with the Flagsmith organisation API key):
  setup      create flags, metrics, segments and experiments in Flagsmith from scratch
  report     regenerate every README number from Flagsmith's results endpoint
  aa         the A/A run's verdict
  killswitch turn the kill switch on or off
  board      serve the public results board
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path

from bantime import __version__
from bantime import config as C
from bantime import ui


# ---------------------------------------------------------------- shared helpers
def _load_cfg(args) -> C.Config:
    return C.load(getattr(args, "config", None))


def _hasher(cfg: C.Config):
    from bantime.identity import Hasher

    return Hasher.from_file(cfg.privacy.salt_file, cfg.experiment.unit)


def _admin_from(args):
    from bantime.admin import Admin

    url = args.flagsmith_url or os.environ.get("BANTIME_FLAGSMITH_URL") or "http://localhost:8000"
    key = args.api_key or os.environ.get("BANTIME_ADMIN_KEY")
    if not key:
        raise SystemExit(ui.error("no Flagsmith organisation API key",
                                  "pass --api-key or set BANTIME_ADMIN_KEY (Organisation settings > API keys)"))
    return Admin(url, key)


def _resolve_env(admin, project: str, environment: str) -> tuple[int, str]:
    p = admin.find_project(project)
    if p is None:
        raise SystemExit(ui.error(f"project {project!r} not found", "run `bantime setup` first"))
    env = next((e for e in admin.environments(p["id"]) if e["name"] == environment), None)
    if env is None:
        raise SystemExit(ui.error(f"environment {environment!r} not found in project {project!r}"))
    return p["id"], env["api_key"]


def _admin_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--flagsmith-url", help="Flagsmith base URL (default $BANTIME_FLAGSMITH_URL or http://localhost:8000)")
    p.add_argument("--api-key", help="organisation API key (default $BANTIME_ADMIN_KEY)")
    p.add_argument("--project", default=os.environ.get("BANTIME_PROJECT", "bantime"))
    p.add_argument("--environment", default=os.environ.get("BANTIME_ENVIRONMENT", "Production"))


# ---------------------------------------------------------------- host commands
def cmd_init(args) -> int:
    from bantime import install

    if os.name != "posix" and not args.root:
        return ui.error("bantime init installs into a Linux host", "use --root DIR to render the files elsewhere")
    root = Path(args.root or "/")
    cfg = C.Config()
    cfg.flagsmith.api_url = args.flagsmith_url.rstrip("/") + ("/" if args.flagsmith_url.rstrip("/").endswith("/api/v1") else "/api/v1/")
    cfg.flagsmith.environment_key = args.env_key
    cfg.flagsmith.request_timeout = args.request_timeout
    cfg.experiment.flag = args.flag
    cfg.experiment.unit = args.unit
    cfg.experiment.namespace = args.namespace
    cfg.experiment.host_group = args.host_group
    cfg.policy.time_scale = args.time_scale
    cfg.tarpit.delay = args.tarpit_delay
    cfg.watcher.stats_bind = args.stats_bind
    if args.kernel_log:
        cfg.watcher.kernel_log = args.kernel_log
    for n in args.trusted or []:
        if n not in cfg.trusted_networks:
            cfg.trusted_networks.append(n)
    problems = cfg.validate()
    if problems:
        return ui.error("; ".join(problems))
    salt = args.salt
    salt_warnings: list[str] = []
    if args.salt_file:
        try:
            salt, salt_warnings = install.read_salt_file(args.salt_file)
        except (OSError, ValueError) as exc:
            return ui.error(f"cannot use --salt-file: {exc}")
    plan = install.plan(root, cfg, salt=salt, auth_log=args.auth_log, trust_ssh_client=not args.no_trust_ssh_client)
    written = install.write(plan)
    ui.heading("bantime init")
    for w in salt_warnings:
        ui.warn(w)
    if plan.replaced_salt:
        ui.warn("replaced a different salt that was already installed: this host's identities change")
    for path in written:
        ui.ok(f"wrote {path}")
    for net in plan.added_trusted:
        ui.ok(f"trusted your current SSH client address {net} so you cannot lock yourself out")
    if cfg.policy.time_scale != 1:
        ui.warn(f"LAB time: every duration is divided by {cfg.policy.time_scale:g} on this host")
    if args.root and args.root != "/":
        ui.info("rendered into --root only; nothing was loaded")
        return 0
    for step in install.activate(plan, start_units=not args.no_systemd):
        ui.ok(step)
    ui.info("next: `bantime doctor` checks the whole path, including Flagsmith")
    return 0


def cmd_hook(args) -> int:
    from bantime import hook, nft
    from bantime.gateway import from_config
    from bantime.state import State

    cfg = _load_cfg(args)
    if args.flagsmith_url:
        cfg.flagsmith.api_url = args.flagsmith_url
    logging.basicConfig(level=logging.WARNING, format="bantime-hook %(levelname)s %(message)s")
    if args.action == "unban":
        return 0  # bans expire through nftables timeouts; see action.d/bantime.conf
    if not args.flagsmith_url and not args.in_process:
        reply = hook.via_agent(cfg.watcher.hook_socket, args.ip, timeout=cfg.flagsmith.request_timeout * 2 + 5)
        if reply is not None:
            reply.pop("ok", None)
            print(json.dumps(reply), flush=True)
            return 0
    try:
        hasher = _hasher(cfg)
    except Exception as exc:  # noqa: BLE001 - without a salt we cannot enrol, but we still ban
        from bantime import policy as pol

        print(f"bantime-hook: no salt ({exc}); applying the stock ban", file=sys.stderr)
        hook.apply(cfg, nft.Nft(), args.ip, pol.default_policy(cfg.policy.default_seconds))
        return 0
    try:
        state = State(cfg.privacy.state_db)
    except Exception as exc:  # noqa: BLE001
        print(f"bantime-hook: state db unavailable ({exc})", file=sys.stderr)
        state = None
    d = hook.handle_ban(cfg, args.ip, hasher=hasher, nft=nft.Nft(), state=state,
                        gateway_factory=lambda: from_config(cfg))
    print(hook.summary_json(d), flush=True)
    return 0


def cmd_tarpit(args) -> int:
    from bantime import tarpit

    cfg = _load_cfg(args)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s tarpit %(levelname)s %(message)s")
    tarpit.run(cfg)
    return 0


def cmd_watch(args) -> int:
    from bantime import nft
    from bantime.gateway import from_config
    from bantime.state import State
    from bantime.watcher import Agent, Processor

    cfg = _load_cfg(args)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s watch %(levelname)s %(message)s")
    proc = Processor(cfg, _hasher(cfg), State(cfg.privacy.state_db), from_config(cfg))
    Agent(cfg, proc, nft=nft.Nft()).run()
    return 0


def cmd_firewall(args) -> int:
    from bantime import nft

    cfg = _load_cfg(args)
    rules = nft.render_ruleset(ssh_port=cfg.ssh_port, tarpit_port=cfg.tarpit.port, trusted=cfg.trusted_networks,
                               nflog_group=cfg.watcher.nflog_group,
                               log_prefix="bantime-knock" if cfg.watcher.kernel_log else None)
    n = nft.Nft()
    if args.action == "show":
        print(rules)
    elif args.action == "apply":
        n.apply_ruleset(rules)
        ui.ok("table inet bantime loaded (live bans carried over)")
    elif args.action == "remove":
        n.remove_table()
        ui.ok("table inet bantime removed: no Bantime bans or redirects remain")
    return 0


def cmd_release(args) -> int:
    from bantime import nft

    nft.Nft().release(args.ip)
    ui.ok("released (removed from the ban and tarpit sets)")
    return 0


def cmd_status(args) -> int:
    from bantime.board_data import host_status
    from bantime.policy import human_seconds

    cfg = _load_cfg(args)
    st = None
    try:
        st = json.loads(Path(cfg.watcher.status_file).read_text())
    except (OSError, ValueError):
        st = host_status(cfg)
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    ui.heading(f"bantime {__version__} on this host")
    print(ui.table([
        ["flag", cfg.experiment.flag],
        ["unit", cfg.experiment.unit + (f" (namespace {cfg.experiment.namespace})" if cfg.experiment.namespace else "")],
        ["mode", cfg.experiment.mode],
        ["host group", cfg.experiment.host_group],
        ["Flagsmith", cfg.flagsmith.api_url],
        ["return window", f"{human_seconds(cfg.experiment.return_window)} real"
         + (f" = {cfg.return_window_host:.0f}s on this host (LAB time_scale {cfg.policy.time_scale:g})" if cfg.policy.time_scale != 1 else "")],
    ]))
    if "counters" not in (st or {}):
        ui.warn("the watcher is not running (no status file); start `bantime watch`")
        return 0
    ks = st.get("killswitch") or {}
    ui.heading("kill switch")
    print("ON: stock bans only, nobody enrolled" if ks.get("on") else "off", "" if not ks.get("error") else f"(last check failed: {ks['error']})")
    ui.heading("identities enrolled from this host (local counts, hashes only)")
    rows = [[arm, v["identities"], v["knocks"], v["guesses"], v["returned"]] for arm, v in (st.get("per_arm_local") or {}).items()]
    print(ui.table(rows, ["arm", "identities", "knocks", "guesses", "returned"], "lrrrr") if rows else "(none yet)")
    ui.heading("decisions")
    print(ui.table([[k, v] for k, v in (st.get("decisions") or {}).items()], ["source", "count"], "lr") or "(none yet)")
    c = st["counters"]
    ui.heading("events sent to Flagsmith")
    print(ui.table([[k, v] for k, v in c["events_sent"].items()], ["event", "sent"], "lr"))
    tp = st.get("tarpit") or {}
    ui.heading("tarpit (host-side)")
    print(f"open sockets {tp.get('open_sockets', 'n/a')}, peak {tp.get('peak_open_sockets', 'n/a')}, "
          f"cap {tp.get('max_clients', 'n/a')} total / {tp.get('max_per_source', 'n/a')} per source, "
          f"rejected at cap {tp.get('rejected_full', 0) + tp.get('rejected_per_source', 0)}")
    return 0


def cmd_independence(args) -> int:
    from bantime.board_data import independence
    from bantime.state import State

    cfg = _load_cfg(args)
    ind = independence(State(cfg.privacy.state_db))
    if args.json:
        print(json.dumps(ind, indent=2))
        return 0
    ui.heading("exposed identities by /24 on this host (host-side, not from Flagsmith)")
    print(ui.table([["identities", ind["identities"]], ["distinct /24 networks", ind["networks"]],
                    ["largest /24", ind["largest_network"]],
                    ["identities sharing a /24", ind["identities_sharing_a_network"]]], align="lr"))
    print(ui.table([[k, v] for k, v in ind["histogram"].items()], ["identities in the /24", "networks"], "rr"))
    return 0


def cmd_doctor(args) -> int:
    from bantime import doctor

    cfg = _load_cfg(args)
    return doctor.run(cfg)


def cmd_ship(args) -> int:
    from bantime import ship

    cfg = _load_cfg(args)
    if args.policy:
        from bantime import policy as pol

        p = pol.parse(args.policy, source="manual")
    else:
        p = ship.evaluate_shipped(cfg)
    ui.heading(f"shipping {p.variant or p.mode}: {p.to_json()}")
    res = ship.apply_ship(cfg, p, root=Path(args.root or "/"), fixed=args.fixed, commit=not args.no_commit,
                          reload=not args.no_reload)
    if not res.changed:
        ui.ok("already shipped: no change")
        return 0
    print(res.diff)
    if res.committed:
        ui.ok(f"committed in {res.repo}: {res.commit_message} ({', '.join(str(f) for f in res.committed_files)})")
    elif args.no_commit:
        ui.ok("written (--no-commit: nothing committed)")
    elif res.repo is not None:
        ui.warn(f"written, but the commit in {res.repo} failed: {res.commit_error}")
    else:
        ui.ok("written (the jail file is not in a git repository such as /etc/fail2ban/.git or /etc/.git)")
    return 0


# ---------------------------------------------------------------- owner commands
def cmd_setup(args) -> int:
    from bantime import provision
    from bantime.identity import load_salt

    admin = _admin_from(args)
    hashes: list[str] = []
    if args.trusted:
        if not args.salt_file:
            return ui.error("--trusted needs --salt-file (the fleet salt) to hash the networks")
        hashes = provision.trusted_net_hashes(load_salt(args.salt_file), args.trusted)
    ui.heading("bantime setup")
    res = provision.run_setup(admin, project_name=args.project, environment_name=args.environment,
                              trusted_hashes=hashes, start=args.start, run_label=args.label or "",
                              which=tuple(args.only or ("main", "aa", "net24")), say=ui.ok)
    out = {
        "project_id": res.project_id, "environment_key": res.environment_key,
        "server_side_key": res.server_key, "flags": res.flags, "experiments": res.experiments,
    }
    if args.write_json:
        Path(args.write_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.write_json).write_text(json.dumps(out, indent=2))
        ui.ok(f"keys and ids written to {args.write_json} (keep it private)")
    ui.heading("give each host its server-side environment key")
    print(f"  sudo bantime init --flagsmith-url {admin.base_url} --env-key <server-side key> --flag {provision.FLAG_MAIN}")
    if not args.start:
        ui.info("experiments are created but not started: set trusted-networks first, then `bantime setup --start`")
    return 0


def cmd_report(args) -> int:
    from bantime import report, results

    admin = _admin_from(args)
    pid, env_key = _resolve_env(admin, args.project, args.environment)
    ui.heading("bantime report (numbers from Flagsmith's results endpoint)")
    shaped = results.fetch(admin, env_key, pid, refresh=args.refresh, wait=args.wait, say=ui.info)
    hosts = json.loads(Path(args.hosts_file).read_text()) if args.hosts_file else []
    for i, url in enumerate(args.hosts or []):
        import requests

        try:
            hosts.append(requests.get(url, timeout=5).json())
        except Exception as exc:  # noqa: BLE001
            ui.warn(f"host stats {url} unreachable: {exc.__class__.__name__}")
            # kept (without the URL) so reconciliation knows the host counts are incomplete
            hosts.append({"reachable": False, "error": exc.__class__.__name__, "name": f"host {i + 1}"})
    label = args.label
    block = args.block or ("results-lab" if "lab" in label.lower() else "results-live")
    out_dir = Path(args.out)
    md = report.write_outputs(shaped, hosts, label, args.note or "", out_dir, block=block)
    if args.table:
        print(report.blog_table(shaped))
    else:
        print(md)
        ui.ok(f"saved {out_dir / 'report.md'}, report.json, board.json and share-card.svg")
    if args.update_readme:
        if report.update_readme(Path(args.update_readme), md, block):
            ui.ok(f"updated the results section of {args.update_readme}")
        else:
            ui.warn(f"no results markers in {args.update_readme}")
    return 0


def cmd_aa(args) -> int:
    from bantime import report, results

    admin = _admin_from(args)
    pid, env_key = _resolve_env(admin, args.project, args.environment)
    shaped = results.fetch(admin, env_key, pid, refresh=args.refresh, wait=60, say=ui.info)
    aa = shaped["experiments"].get("aa")
    if not aa:
        return ui.error("no A/A experiment found", "run `bantime setup` (it creates bantime_ssh_offender_policy_aa)")
    print("\n".join(report.experiment_markdown(aa)))
    st = results.aa_status(shaped)
    (ui.info if st["state"] != "missing" else ui.warn)(st["text"])
    return 0


def cmd_killswitch(args) -> int:
    from bantime import provision

    admin = _admin_from(args)
    pid, env_key = _resolve_env(admin, args.project, args.environment)
    feat = admin.find_feature(pid, provision.FLAG_KILL)
    if feat is None:
        return ui.error("kill switch flag not found", "run `bantime setup`")
    if args.state == "status":
        st = admin.env_feature_state(env_key, feat["id"])
        print("ON" if st["enabled"] else "off")
        return 0
    admin.set_enabled(env_key, feat["id"], args.state == "on")
    (ui.warn if args.state == "on" else ui.ok)(
        f"kill switch {args.state.upper()}: " + ("hosts return to the stock ban within one poll interval"
                                                 if args.state == "on" else "experiment resumes on every host"))
    return 0


def cmd_board(args) -> int:
    from bantime.board import BoardSettings, serve

    if args.export and not args.snapshot:
        return ui.error("--export needs --snapshot PATH",
                        "the static board is built from a board.json written by `bantime report`; no key is used")
    if args.snapshot:
        if not Path(args.snapshot).is_file():
            return ui.error(f"snapshot file {args.snapshot} not found", "run `bantime report` (it writes board.json)")
        if args.export:
            from bantime.board import export
            try:
                written = export(args.snapshot, args.export)
            except ValueError as exc:
                return ui.error(f"export refused: {exc}", "regenerate board.json with `bantime report`")
            ui.ok(f"static board written to {args.export} ({len(written)} files: {', '.join(written)})")
            return 0
        logging.basicConfig(level=logging.INFO, format="%(asctime)s board %(levelname)s %(message)s")
        serve(BoardSettings(flagsmith_url="", api_key="", project=args.project, environment=args.environment,
                            snapshot=args.snapshot, port=args.port, bind=args.bind))
        return 0
    key = args.api_key or os.environ.get("BANTIME_ADMIN_KEY")
    if not key:
        return ui.error("no Flagsmith key for the board",
                        "pass --api-key or set BANTIME_ADMIN_KEY, or serve a report with --snapshot board.json")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s board %(levelname)s %(message)s")
    serve(BoardSettings(
        flagsmith_url=args.flagsmith_url or os.environ.get("BANTIME_FLAGSMITH_URL", "http://localhost:8000"),
        api_key=key, project=args.project, environment=args.environment,
        hosts=[h for h in (args.hosts or []) if h], label=args.label, note=args.note or "",
        refresh_every=args.refresh_every, port=args.port, bind=args.bind))
    return 0


# ---------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bantime", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"bantime {__version__}")
    p.add_argument("--config", help="host config file (default $BANTIME_CONFIG or /etc/bantime/bantime.toml)")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command")

    s = sub.add_parser("init", help="install Bantime on this host")
    s.add_argument("--flagsmith-url", required=True, help="e.g. https://flags.example.com")
    s.add_argument("--env-key", required=True, help="server-side environment key (starts with 'ser.')")
    s.add_argument("--flag", default="bantime_ssh_offender_policy")
    s.add_argument("--unit", choices=["ip", "net24"], default="ip")
    s.add_argument("--namespace", default="", help="identity prefix, e.g. 'aa' on the A/A host")
    s.add_argument("--host-group", default="production")
    s.add_argument("--trusted", action="append", help="CIDR never banned or enrolled (repeatable)")
    salt_opt = s.add_mutually_exclusive_group()
    salt_opt.add_argument("--salt", help="the fleet salt (same on every host); visible in the process list, "
                                         "prefer --salt-file. Generated if absent and none is installed")
    salt_opt.add_argument("--salt-file", metavar="PATH",
                          help="read the fleet salt from this 0600 file and install it to /etc/bantime/salt")
    s.add_argument("--auth-log", help="sshd log file, or 'journal' (auto-detected)")
    s.add_argument("--kernel-log", help="read knocks from this kernel log file instead of NFLOG")
    s.add_argument("--time-scale", type=float, default=1.0, help="LAB ONLY: divide every duration by this")
    s.add_argument("--tarpit-delay", type=float, default=10.0, help="seconds between tarpit banner lines")
    s.add_argument("--request-timeout", type=float, default=5.0, help="seconds to wait for Flagsmith before the stock ban")
    s.add_argument("--stats-bind", default="127.0.0.1:9922", help="host status endpoint; empty to disable")
    s.add_argument("--root", help="render into this directory instead of / (nothing is loaded)")
    s.add_argument("--no-systemd", action="store_true", help="do not enable systemd units")
    s.add_argument("--no-trust-ssh-client", action="store_true", help="do not auto-trust $SSH_CLIENT")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("hook", help="called by fail2ban")
    s.add_argument("action", choices=["ban", "unban"])
    s.add_argument("ip")
    s.add_argument("--jail", default="sshd")
    s.add_argument("--flagsmith-url", help=argparse.SUPPRESS)
    s.add_argument("--in-process", action="store_true", help="do not hand the ban to the running watcher")
    s.set_defaults(fn=cmd_hook)

    sub.add_parser("tarpit", help="run the tarpit listener").set_defaults(fn=cmd_tarpit)
    sub.add_parser("watch", help="run the event recorder").set_defaults(fn=cmd_watch)

    s = sub.add_parser("firewall", help="manage the nftables table")
    s.add_argument("action", choices=["apply", "remove", "show"])
    s.set_defaults(fn=cmd_firewall)

    s = sub.add_parser("release", help="lift the ban or tarpit on one address")
    s.add_argument("ip")
    s.set_defaults(fn=cmd_release)

    s = sub.add_parser("status", help="what this host is doing")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_status)

    s = sub.add_parser("independence", help="/24 clustering of exposed identities on this host")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_independence)

    sub.add_parser("doctor", help="check this host end to end").set_defaults(fn=cmd_doctor)

    s = sub.add_parser("ship", help="write the rolled-out winner into jail.local")
    s.add_argument("--fixed", action="store_true", help="stop consulting Flagsmith after shipping")
    s.add_argument("--policy", help="ship this JSON policy instead of reading the flag")
    s.add_argument("--root", help=argparse.SUPPRESS)
    s.add_argument("--no-commit", action="store_true")
    s.add_argument("--no-reload", action="store_true")
    s.set_defaults(fn=cmd_ship)

    s = sub.add_parser("setup", help="create flags, metrics, segments, experiments in Flagsmith")
    _admin_args(s)
    s.add_argument("--trusted", action="append", help="CIDR for the trusted-networks segment (repeatable)")
    s.add_argument("--salt-file", help="fleet salt file, needed to hash --trusted networks")
    s.add_argument("--start", action="store_true", help="start the experiments")
    s.add_argument("--label", help="suffix for experiment names")
    s.add_argument("--only", action="append", choices=["main", "aa", "net24"])
    s.add_argument("--write-json", help="write keys and ids here (private)")
    s.set_defaults(fn=cmd_setup)

    s = sub.add_parser("report", help="regenerate README numbers from Flagsmith")
    _admin_args(s)
    s.add_argument("--refresh", action="store_true", help="ask Flagsmith to recompute first (max once per 5 min)")
    s.add_argument("--wait", type=float, default=90)
    s.add_argument("--label", default="live traffic", help="data source label, e.g. 'lab simulation'")
    s.add_argument("--note", help="one sentence printed beside the label")
    s.add_argument("--hosts", action="append", help="host status URL for /24 and tarpit counts (repeatable)")
    s.add_argument("--hosts-file", help="JSON list of host status objects collected elsewhere")
    s.add_argument("--out", default=".run/report")
    s.add_argument("--update-readme", help="replace the results block in this README")
    s.add_argument("--block", choices=["results-live", "results-lab"], help="README block (default from --label)")
    s.add_argument("--table", action="store_true", help="print only the blog-ready results table to stdout")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("aa", help="the A/A run's verdict")
    _admin_args(s)
    s.add_argument("--refresh", action="store_true")
    s.set_defaults(fn=cmd_aa)

    s = sub.add_parser("killswitch", help="turn the kill switch on/off")
    _admin_args(s)
    s.add_argument("state", choices=["on", "off", "status"])
    s.set_defaults(fn=cmd_killswitch)

    s = sub.add_parser("board", help="serve the results board")
    _admin_args(s)
    s.add_argument("--hosts", action="append", help="host status URL (repeatable)")
    s.add_argument("--label", default="live", help="'live' or 'lab simulation'")
    s.add_argument("--note")
    s.add_argument("--refresh-every", type=float, default=0, help="ask Flagsmith to recompute every N s (>= 300)")
    s.add_argument("--port", type=int, default=8150)
    s.add_argument("--bind", default="0.0.0.0")
    s.add_argument("--snapshot", metavar="PATH", help="serve a board.json written by `bantime report` (no key needed)")
    s.add_argument("--export", metavar="DIR", help="with --snapshot: write a static copy of the board to DIR and exit")
    s.set_defaults(fn=cmd_board)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args) or 0)
    except FileNotFoundError as exc:
        return ui.error(str(exc))
    except KeyboardInterrupt:
        return 130
