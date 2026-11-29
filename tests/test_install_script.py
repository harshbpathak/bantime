"""scripts/install.sh: syntax, --help, argument handling and a dry run. Needs bash; skipped otherwise."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "install.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not on PATH")


def run(args=(), *, uid: int = 1000, env: dict | None = None, os_release: Path | None = None):
    """Run the installer under bash with `id` (and a fake python) replaced by exported functions,
    so the result does not depend on who runs the tests or what the machine has installed."""
    prelude = (
        f"id() {{ echo {uid}; }}; export -f id; "
        "fakepy() { echo 3.12; }; export -f fakepy; "
        'exec bash "$0" "$@"'
    )
    full_env = {**os.environ, "BANTIME_INSTALL_DRY_RUN": "1", "BANTIME_PYTHON": "fakepy"}
    if os_release is not None:
        full_env["BANTIME_OS_RELEASE"] = os_release.as_posix()
    full_env.update(env or {})
    return subprocess.run([BASH, "-c", prelude, SCRIPT.as_posix(), *args], capture_output=True, text=True,
                          env=full_env, timeout=30)


@pytest.fixture
def debian(tmp_path):
    p = tmp_path / "os-release"
    p.write_text('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n')
    return p


def test_syntax():
    r = subprocess.run([BASH, "-n", SCRIPT.as_posix()], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    dash = shutil.which("dash")
    if dash:
        r = subprocess.run([dash, "-n", SCRIPT.as_posix()], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr


def test_strict_mode_and_lf_endings():
    raw = SCRIPT.read_bytes()
    assert raw.startswith(b"#!/bin/sh\n")
    assert b"\r\n" not in raw
    assert re.search(r"^set -eu$", raw.decode(), re.M)


def test_help():
    r = run(["--help"])
    assert r.returncode == 0
    assert "Usage: install.sh" in r.stdout
    assert "--uninstall" in r.stdout and "--no-apt" in r.stdout


def test_no_option_takes_a_value():
    text = SCRIPT.read_text()
    # Every option is a bare flag: nothing reads the next argument or shifts past it.
    assert not re.search(r'"\$2"|\$\{2|shift 2|\$OPTARG|getopts', text)


@pytest.mark.parametrize("args", [["--env-key", "ser.SECRET123"], ["--env-key=ser.SECRET123"],
                                  ["--salt", "SECRET123"], ["--salt-file=/root/SECRET123"], ["SECRET123"]])
def test_refuses_secrets_without_echoing_them(args, debian):
    r = run(args, uid=0, os_release=debian)
    assert r.returncode != 0
    assert "SECRET123" not in r.stdout + r.stderr
    assert "apt-get" not in r.stdout


def test_refuses_non_root(debian):
    r = run([], uid=1000, os_release=debian)
    assert r.returncode == 1
    assert "run this as root" in r.stderr
    assert "+ " not in r.stdout  # stopped before any action


def test_refuses_other_os(tmp_path):
    p = tmp_path / "os-release"
    p.write_text('PRETTY_NAME="Fedora Linux 40"\nID=fedora\n')
    r = run([], uid=0, os_release=p)
    assert r.returncode == 1
    assert "Debian and Ubuntu only" in r.stderr


def test_dry_run_install(debian):
    r = run([], uid=0, os_release=debian, env={"BANTIME_REF": "v0.1.0"})
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert "+ fakepy -m venv /opt/bantime" in out
    assert "pip install" in out and "git+https://github.com/harshbpathak/bantime@v0.1.0" in out
    assert "+ ln -sfn /opt/bantime/bin/bantime /usr/local/bin/bantime" in out
    assert "+ install -d -m 700 /etc/bantime" in out
    # Stops before init and says what to run next, with the lockout warning.
    assert "+ bantime init" not in out and "bantime init" in out
    for flag in ("--flagsmith-url", "--env-key", "--trusted", "--salt-file"):
        assert flag in out
    assert "sudo bantime doctor" in out
    assert "console" in out and "bantime firewall remove" in out


def test_dry_run_no_apt_and_pkg_override(debian):
    r = run(["--no-apt"], uid=0, os_release=debian, env={"BANTIME_PKG": "/tmp/bantime-0.1.0-py3-none-any.whl"})
    if r.returncode != 0:  # fail2ban-client / nft absent on this machine: --no-apt must say so
        assert "not found" in r.stderr and "--no-apt" in r.stderr
        return
    assert "apt-get" not in r.stdout
    assert "/tmp/bantime-0.1.0-py3-none-any.whl" in r.stdout


def test_dry_run_uninstall_keeps_config_unless_purge():
    r = run(["--uninstall"], uid=0)
    assert r.returncode == 0, r.stderr
    assert "rm -rf /etc/bantime" not in r.stdout
    assert "kept /etc/bantime" in r.stdout
    r = run(["--uninstall", "--purge"], uid=0)
    assert r.returncode == 0, r.stderr
    assert "+ rm -rf /etc/bantime /var/lib/bantime" in r.stdout


def test_purge_needs_uninstall():
    r = run(["--purge"], uid=0)
    assert r.returncode == 1
    assert "--purge only works with --uninstall" in r.stderr
