"""The planted positive control's decision rule (lab/attacker/bots.py, reactive cohort)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

BOTS_PATH = Path(__file__).resolve().parents[1] / "lab" / "attacker" / "bots.py"


@pytest.fixture(scope="module")
def bots():
    spec = importlib.util.spec_from_file_location("lab_bots", BOTS_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lab_bots"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_imports_without_asyncssh(monkeypatch):
    monkeypatch.setitem(sys.modules, "asyncssh", None)  # makes `import asyncssh` raise ImportError
    spec = importlib.util.spec_from_file_location("lab_bots_noasyncssh", BOTS_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.asyncssh is None
    assert mod.reactive_verdict([]) == mod.RETURN


def test_reactive_is_a_behaviour(bots):
    assert bots.BEHAVIOURS["reactive"] is bots.reactive


def test_nothing_seen_or_only_open_means_return(bots):
    assert bots.reactive_verdict([]) == bots.RETURN
    assert bots.reactive_verdict([(0.0, bots.OPEN, 0.0), (8.0, bots.OPEN, 0.0)]) == bots.RETURN


def test_short_ban_keeps_it_coming_back(bots):
    # 10-minute ban: dropped right after the trip, open again on the next look.
    obs = [(0.0, bots.OPEN, 0.0), (0.1, bots.DROPPED, 0.03),
           (1.1, bots.OPEN, 0.0), (1.2, bots.DROPPED, 0.03),
           (2.2, bots.OPEN, 0.0), (30.0, bots.OPEN, 0.0)]
    assert bots.reactive_verdict(obs) == bots.RETURN


def test_long_ban_makes_it_leave(bots):
    g = bots.BLOCKED_GIVE_UP_HOURS
    obs = [(0.0, bots.OPEN, 0.0), (0.1, bots.DROPPED, 0.03), (0.1 + g, bots.DROPPED, 0.03)]
    assert bots.reactive_verdict(obs) == bots.GONE_BLOCKED
    # just under the threshold: not yet
    obs = [(0.1, bots.DROPPED, 0.03), (0.1 + g - 0.01, bots.DROPPED, 0.03)]
    assert bots.reactive_verdict(obs) == bots.RETURN


def test_open_breaks_the_dropped_run(bots):
    g = bots.BLOCKED_GIVE_UP_HOURS
    obs = [(0.0, bots.DROPPED, 0.0), (g * 0.6, bots.OPEN, 0.0), (g * 1.2, bots.DROPPED, 0.0)]
    assert bots.reactive_verdict(obs) == bots.RETURN


def test_other_outcomes_are_neutral(bots):
    g = bots.BLOCKED_GIVE_UP_HOURS
    obs = [(0.0, bots.DROPPED, 0.0), (g / 2, bots.OTHER, 0.0), (g, bots.DROPPED, 0.0)]
    assert bots.reactive_verdict(obs) == bots.GONE_BLOCKED


def test_tarpit_hang_makes_it_leave(bots):
    s = bots.STUCK_GIVE_UP_HOURS
    assert bots.reactive_verdict([(0.0, bots.OPEN, 0.0), (0.1, bots.STUCK, s)]) == bots.GONE_TARPIT
    # stuck time adds up across attempts
    assert bots.reactive_verdict([(0.0, bots.STUCK, s / 2), (5.0, bots.STUCK, s / 2)]) == bots.GONE_TARPIT
    assert bots.reactive_verdict([(0.0, bots.STUCK, s / 4)]) == bots.RETURN


def test_one_tarpit_hang_is_enough_by_construction(bots):
    assert bots.BANNER_PATIENCE_HOURS >= bots.STUCK_GIVE_UP_HOURS


def test_long_ban_recognised_inside_the_return_window(bots):
    # Retrying every BLOCKED_RETRY_HOURS while dropped, a 24 h ban is recognised long before
    # the 24-lab-hour return window closes, and a 10-minute ban is over by the first retry.
    assert bots.BLOCKED_RETRY_HOURS > 10 / 60
    assert bots.BLOCKED_GIVE_UP_HOURS > 10 / 60
    assert bots.BLOCKED_GIVE_UP_HOURS + 2 * bots.BLOCKED_RETRY_HOURS < 24


def test_order_does_not_matter(bots):
    g = bots.BLOCKED_GIVE_UP_HOURS
    obs = [(g, bots.DROPPED, 0.0), (0.0, bots.DROPPED, 0.0)]
    assert bots.reactive_verdict(obs) == bots.GONE_BLOCKED


def test_next_wait(bots):
    assert bots.next_wait_hours([], 8.0, 0.0) == 4.0
    assert bots.next_wait_hours([(0.0, bots.OPEN, 0.0)], 8.0, 0.5) == 8.0
    dropped = [(0.0, bots.OPEN, 0.0), (0.1, bots.DROPPED, 0.0)]
    assert bots.in_dropped_run(dropped)
    assert bots.next_wait_hours(dropped, 8.0, 0.9) == bots.BLOCKED_RETRY_HOURS
    assert not bots.in_dropped_run(dropped + [(0.2, bots.STUCK, 0.01), (1.0, bots.OPEN, 0.0)])


def test_stubborn_address_always_returns(bots):
    g = bots.BLOCKED_GIVE_UP_HOURS
    obs = [(0.0, bots.DROPPED, 0.0), (g, bots.DROPPED, 0.0), (g, bots.STUCK, 10.0)]
    assert bots.reactive_verdict(obs, stubborn=True) == bots.RETURN
    assert 0.0 < bots.STUBBORN_SHARE < 1.0


def test_lab_board_host_port_can_move_off_8150():
    """The lab board's host port comes from BT_BOARD_PORT (default 8150), so a board already
    running on 8150 (e.g. `bantime board --snapshot`) does not stop `lab/run.py up`."""
    compose = (Path(__file__).resolve().parents[1] / "lab" / "docker-compose.yml").read_text(encoding="utf-8")
    assert '"127.0.0.1:${BT_BOARD_PORT:-8150}:8150"' in compose
    assert '"127.0.0.1:8150:8150"' not in compose
