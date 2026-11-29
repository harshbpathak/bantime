"""`bantime ship`: config path, explicit-path commits, etckeeper repository, reload."""
from __future__ import annotations

import shutil
import subprocess
import tomllib

import pytest

from bantime import config as C
from bantime import install, ship
from bantime import policy as pol

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

WINNER = pol.parse('{"mode":"ban","seconds":86400}', variant="ban_24h")


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          capture_output=True, text=True, check=True).stdout


def make_repo(path):
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q")
    git(path, "add", "-A")
    git(path, "commit", "-q", "--allow-empty", "-m", "baseline")


def installed(root, cfg=None):
    cfg = cfg or C.Config()
    install.write(install.plan(root, cfg, salt="s" * 64, auth_log="journal", trust_ssh_client=False))
    return cfg


@pytest.fixture(autouse=True)
def no_reload(monkeypatch):
    calls = []
    monkeypatch.setattr(ship, "reload_fail2ban", lambda: calls.append("reload"))
    return calls


def test_ship_commits_only_its_files_in_etc_fail2ban(tmp_path, no_reload):
    cfg = installed(tmp_path)
    f2b = tmp_path / "etc/fail2ban"
    make_repo(f2b)
    (f2b / "unrelated.local").write_text("pending\n")          # someone else's uncommitted work
    git(f2b, "add", "unrelated.local")                         # even when already staged
    res = ship.apply_ship(cfg, WINNER, root=tmp_path)
    assert res.committed and res.repo is not None
    changed = git(f2b, "show", "--name-only", "--format=", "HEAD").split()
    assert changed == ["jail.d/bantime.local"]                 # bantime.toml is outside this repo
    assert "bantime: ship ban_24h" in git(f2b, "log", "-1", "--format=%s")
    assert "unrelated.local" in git(f2b, "status", "--porcelain")
    assert no_reload == ["reload"]


def test_ship_commits_jail_and_config_in_etckeeper_repo(tmp_path):
    cfg = installed(tmp_path)
    make_repo(tmp_path / "etc")                                # etckeeper: /etc/.git
    (tmp_path / "etc/other.conf").write_text("x\n")
    res = ship.apply_ship(cfg, WINNER, root=tmp_path, reload=False)
    assert res.committed
    changed = sorted(git(tmp_path / "etc", "show", "--name-only", "--format=", "HEAD").split())
    assert changed == ["bantime/bantime.toml", "fail2ban/jail.d/bantime.local"]
    assert "other.conf" in git(tmp_path / "etc", "status", "--porcelain")


def test_ship_writes_the_config_in_use_not_the_default(tmp_path, monkeypatch):
    installed(tmp_path)
    custom = tmp_path / "srv/bantime/custom.toml"
    custom.parent.mkdir(parents=True)
    custom.write_text((tmp_path / "etc/bantime/bantime.toml").read_text())
    default_before = (tmp_path / "etc/bantime/bantime.toml").read_text()
    monkeypatch.setenv("BANTIME_CONFIG", str(custom))
    monkeypatch.setenv("BANTIME_ENV_KEY", "ser.from-environment")
    cfg = C.load()
    res = ship.apply_ship(cfg, WINNER, root=tmp_path, commit=False, reload=False)
    assert res.changed and "/srv/bantime/custom.toml" in res.diff
    written = C.from_dict(tomllib.loads(custom.read_text()))
    assert written.policy.default_seconds == 86400
    assert written.flagsmith.environment_key != "ser.from-environment"   # env overrides stay out of the file
    assert (tmp_path / "etc/bantime/bantime.toml").read_text() == default_before


def test_ship_no_commit_leaves_repo_alone(tmp_path):
    cfg = installed(tmp_path)
    f2b = tmp_path / "etc/fail2ban"
    make_repo(f2b)
    head = git(f2b, "rev-parse", "HEAD")
    res = ship.apply_ship(cfg, WINNER, root=tmp_path, commit=False, reload=False)
    assert res.changed and not res.committed
    assert git(f2b, "rev-parse", "HEAD") == head


def test_ship_without_repo_writes_and_does_not_commit(tmp_path, no_reload):
    cfg = installed(tmp_path)
    res = ship.apply_ship(cfg, WINNER, root=tmp_path)
    assert res.changed and not res.committed and res.repo is None
    assert "bantime  = 86400" in (tmp_path / "etc/fail2ban/jail.d/bantime.local").read_text()
    again = ship.apply_ship(C.load(tmp_path / "etc/bantime/bantime.toml"), WINNER, root=tmp_path)
    assert not again.changed
