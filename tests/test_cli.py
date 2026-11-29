"""CLI dispatch: every subcommand parses to its handler, --version, and bad input exits non-zero."""
import json

import pytest

from bantime import cli
from bantime import config as C

COMMANDS = {
    "init": ["init", "--flagsmith-url", "https://flags.example.com", "--env-key", "ser.k", "--root", "x"],
    "hook": ["hook", "ban", "198.51.100.7", "--jail", "sshd"],
    "tarpit": ["tarpit"],
    "watch": ["watch"],
    "firewall": ["firewall", "show"],
    "release": ["release", "198.51.100.7"],
    "status": ["status", "--json"],
    "independence": ["independence", "--json"],
    "doctor": ["doctor"],
    "ship": ["ship", "--no-commit", "--no-reload"],
    "setup": ["setup", "--only", "main", "--only", "aa", "--start"],
    "report": ["report", "--refresh", "--label", "lab simulation"],
    "aa": ["aa", "--refresh"],
    "killswitch": ["killswitch", "status"],
    "board": ["board", "--port", "8151"],
}


def parse(argv):
    return cli.build_parser().parse_args(argv)


def test_every_documented_command_is_covered():
    sub = next(a for a in cli.build_parser()._actions if a.dest == "cmd")
    assert set(sub.choices) == set(COMMANDS)


@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_subcommand_parses_to_its_handler(name):
    args = parse(["--config", "c.toml", *COMMANDS[name]])
    assert args.cmd == name and args.fn is getattr(cli, f"cmd_{name}") and args.config == "c.toml"


def test_parsed_options():
    a = parse(COMMANDS["setup"])
    assert a.only == ["main", "aa"] and a.start and a.project and a.environment
    a = parse(COMMANDS["init"])
    assert a.unit == "ip" and a.flag == "bantime_ssh_offender_policy" and a.time_scale == 1.0
    a = parse(COMMANDS["hook"])
    assert (a.action, a.ip, a.in_process) == ("ban", "198.51.100.7", False)


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "bantime 0.1.0"


@pytest.mark.parametrize("argv", [
    ["frobnicate"],                       # unknown command
    [],                                   # no command
    ["hook", "block", "1.2.3.4"],         # bad choice
    ["killswitch", "maybe"],
    ["init", "--env-key", "ser.k"],       # missing required option
    ["init", "--flagsmith-url", "u", "--env-key", "k", "--unit", "host"],
])
def test_bad_input_exits_non_zero(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code != 0


def test_missing_config_is_an_error_not_a_traceback(tmp_path, capsys):
    assert cli.main(["--config", str(tmp_path / "none.toml"), "status"]) == 1
    assert "no config at" in capsys.readouterr().err


def test_status_json_without_watcher(tmp_path, capsys):
    cfg = C.Config()
    cfg.watcher.status_file = str(tmp_path / "agent.json")
    path = tmp_path / "bantime.toml"
    path.write_text(C.dumps(cfg))
    assert cli.main(["--config", str(path), "status", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["source"] == "host" and "counters" not in st


def test_hook_unban_is_a_no_op(tmp_path):
    path = tmp_path / "bantime.toml"
    path.write_text(C.dumps(C.Config()))
    assert cli.main(["--config", str(path), "hook", "unban", "198.51.100.7"]) == 0


def test_owner_command_without_key_exits_non_zero(monkeypatch, capsys):
    monkeypatch.delenv("BANTIME_ADMIN_KEY", raising=False)
    with pytest.raises(SystemExit) as exc:
        cli.main(["killswitch", "status"])
    assert exc.value.code == 1 and "organisation API key" in capsys.readouterr().err
