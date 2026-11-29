"""scripts/power.py: the README's "What it takes to get the answer" table."""

import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("power", Path(__file__).parents[1] / "scripts" / "power.py")
power = importlib.util.module_from_spec(spec)
spec.loader.exec_module(power)


@pytest.mark.parametrize(("baseline", "drop", "expected"), [
    (0.30, 0.10, 356), (0.50, 0.10, 470), (0.65, 0.10, 455), (0.50, 0.15, 206), (0.50, 0.05, 1895),
])
def test_readme_table(baseline, drop, expected):
    assert power.n_per_arm(baseline, drop) == expected


def test_lab_run_12_detectable_drop():
    assert power.smallest_drop(96, 0.65) == pytest.approx(0.23)


def test_smaller_drops_need_more_attackers():
    assert power.n_per_arm(0.5, 0.05) > power.n_per_arm(0.5, 0.10) > power.n_per_arm(0.5, 0.15)


def test_rejects_impossible_inputs():
    with pytest.raises(ValueError):
        power.n_per_arm(0.1, 0.2)
