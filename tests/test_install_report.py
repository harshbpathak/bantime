import json
import tomllib
from pathlib import Path

import pytest

from bantime import config as C
from bantime import install, provision, report, results, ship
from bantime import policy as pol

from .conftest import SALT

HERE = Path(__file__).parent


def test_config_roundtrip():
    cfg = C.Config()
    cfg.flagsmith.environment_key = "ser.x"
    cfg.trusted_networks.append("192.0.2.0/24")
    cfg.policy.time_scale = 360
    back = C.from_dict(tomllib.loads(C.dumps(cfg)))
    assert back.flagsmith.environment_key == "ser.x" and "192.0.2.0/24" in back.trusted_networks
    assert back.return_window_host == 240 and back.default_ban_host == pytest.approx(600 / 360)


def test_config_rejects_unknown_keys():
    with pytest.raises(ValueError):
        C.from_dict({"policy": {"bantime": 5}})
    assert C.Config(trusted_networks=["nope"]).validate()


def test_events_url_derivation():
    s = C.FlagsmithSettings(api_url="https://flags.example.com/api/v1/")
    assert s.resolved_events_url() == "https://flags.example.com/api/"


def test_init_renders_everything(tmp_path, monkeypatch):
    monkeypatch.setenv("SSH_CLIENT", "192.0.2.50 51000 22")
    (tmp_path / "var/log").mkdir(parents=True)
    (tmp_path / "var/log/auth.log").write_text("")
    cfg = C.Config()
    cfg.flagsmith.environment_key = "ser.abc"
    plan = install.plan(tmp_path, cfg, salt="s" * 64, auth_log=None)
    install.write(plan)
    jail = (tmp_path / "etc/fail2ban/jail.d/bantime.local").read_text()
    assert "action   = bantime" in jail and "bantime  = 600" in jail
    assert "192.0.2.50/32" in jail                      # the operator's own address is trusted
    assert "logpath  = /var/log/auth.log" in jail and "backend  = auto" in jail
    action = (tmp_path / "etc/fail2ban/action.d/bantime.conf").read_text()
    assert "hook ban <ip>" in action
    conf = C.from_dict(tomllib.loads((tmp_path / "etc/bantime/bantime.toml").read_text()))
    assert conf.flagsmith.environment_key == "ser.abc" and conf.watcher.auth_log == "/var/log/auth.log"
    assert (tmp_path / "etc/bantime/salt").read_text().strip() == "s" * 64
    assert "table inet bantime" in (tmp_path / "etc/bantime/bantime.nft").read_text()
    for unit in ("bantime-firewall", "bantime-tarpit", "bantime-watch"):
        assert (tmp_path / f"etc/systemd/system/{unit}.service").exists()
    assert "dbpurgeage" in (tmp_path / "etc/fail2ban/fail2ban.d/bantime.local").read_text()


def test_init_keeps_existing_salt(tmp_path):
    (tmp_path / "etc/bantime").mkdir(parents=True)
    (tmp_path / "etc/bantime/salt").write_text("k" * 64)
    plan = install.plan(tmp_path, C.Config(), salt=None, auth_log="journal", trust_ssh_client=False)
    assert plan.salt == "k" * 64 and plan.backend == "systemd"


def test_trusted_segment_hashes_cover_the_range():
    hashes = provision.trusted_net_hashes(SALT, ["172.29.0.0/23", "192.0.2.7/32"])
    assert len(hashes) == 3 and all(h.startswith("net24:") for h in hashes)
    rules = provision.trusted_rules(hashes)
    conds = rules[0]["rules"][0]["conditions"]
    assert conds[0]["operator"] == "IN" and len(conds[0]["value"].split(",")) == 3
    with pytest.raises(ValueError):
        provision.trusted_net_hashes(SALT, ["10.0.0.0/8"])


def _sample_results():
    """Shaped like Flagsmith's results payload (see the field guide), numbers made up for the test only."""
    exp = {"id": 7, "name": "bantime main", "status": "running", "feature": {"name": "bantime_ssh_offender_policy"},
           "metrics": [{"metric": 1, "metric_name": "bantime_returned", "aggregation": "occurrence", "direction": "down",
                        "expected_direction": "decrease"},
                       {"metric": 2, "metric_name": "bantime_knocks", "aggregation": "count", "direction": "down",
                        "expected_direction": "decrease"}]}
    res = {"as_of": "x", "is_final": False, "payload": {"srm_p_value": None, "metrics": [
        {"metric_id": 1, "variants": {"control": {"n": 60, "sum": 30.0}, "tarpit": {"n": 55, "sum": 11.0}},
         "inference": {"tarpit": {"lift": -0.6, "ci_low": -0.8, "ci_high": -0.3, "chance_to_win": 0.99}}},
        {"metric_id": 2, "variants": {"control": {"n": 60, "sum": 600.0}, "tarpit": {"n": 55, "sum": 50.0}},
         "inference": {"tarpit": None}},
    ]}}
    expo = {"as_of": "x", "payload": {"excluded_identities": 1, "timeseries": {"points": [
        {"bucket": "b1", "new_identities": {"control": 60, "tarpit": 55}}]}}}
    return results.shape_experiment("main", exp, res, expo)


def test_shape_and_report_copy_flagsmith_numbers():
    shaped = _sample_results()
    prim = shaped["metrics"][0]
    assert prim["role"] == "primary" and prim["variants"]["control"]["mean"] == 0.5
    assert prim["inference"]["tarpit"]["verdict"] == "computed"   # no winner label is derived
    assert shaped["metrics"][1]["inference"]["tarpit"] is None
    md = report.markdown({"experiments": {"main": shaped}}, "lab simulation", "test", block="results-lab")
    assert md.startswith("<!-- bantime:results-lab:start -->")
    assert "**Data source: lab simulation.**" in md
    assert "| tarpit | 55 | 20.0% (11/55) | 0.91 |" in md
    assert "-60.0% | -80.0% to -30.0% | 99.0% |" in md
    assert "better than control" not in md and "winner" not in md.lower()
    assert "Flagsmith returned null." in md and "at most once" in md
    assert "Flagsmith reports \"collecting data\"" not in md and "| collecting data |" not in md


def test_readme_block_replacement(tmp_path):
    p = tmp_path / "README.md"
    p.write_text(f"intro\n{report.START}\nold\n{report.END}\noutro\n")
    assert report.update_readme(p, f"{report.START}\nnew\n{report.END}")
    assert p.read_text() == f"intro\n{report.START}\nnew\n{report.END}\noutro\n"


def test_aa_status_reading():
    def shaped(inf):
        return {"experiments": {"aa": {"metrics": [{"name": "bantime_returned", "inference": {"ban_10m_b": inf}}]}}}
    assert results.aa_status(shaped(None))["state"] == "collecting"
    st = results.aa_status(shaped({"chance_to_win": 0.6, "lift": 0.02, "ci_low": -0.1, "ci_high": 0.14}))
    assert st["state"] == "computed" and "chance to win 60.0%" in st["text"] and "+2.0%" in st["text"]


def test_ship_writes_reviewable_diff(tmp_path):
    (tmp_path / "var/log").mkdir(parents=True)
    (tmp_path / "var/log/auth.log").write_text("")
    cfg = C.Config()
    install.write(install.plan(tmp_path, cfg, salt="s" * 64, auth_log=None, trust_ssh_client=False))
    res = ship.apply_ship(cfg, pol.parse('{"mode":"ban","seconds":86400}', variant="ban_24h"), root=tmp_path,
                          commit=False, reload=False)
    assert res.changed and "-bantime  = 600" in res.diff and "+bantime  = 86400" in res.diff
    assert "+# shipped: ban_24h" in res.diff
    new_cfg = C.from_dict(tomllib.loads((tmp_path / "etc/bantime/bantime.toml").read_text()))
    assert new_cfg.policy.default_seconds == 86400 and new_cfg.experiment.mode == "experiment"
    again = ship.apply_ship(new_cfg, pol.parse('{"mode":"ban","seconds":86400}', variant="ban_24h"), root=tmp_path,
                            commit=False, reload=False)
    assert not again.changed


def test_ship_tarpit_fixed(tmp_path):
    cfg = C.Config()
    install.write(install.plan(tmp_path, cfg, salt="s" * 64, auth_log="journal", trust_ssh_client=False))
    res = ship.apply_ship(cfg, pol.parse('{"mode":"tarpit","seconds":86400}', variant="tarpit"), root=tmp_path,
                          fixed=True, commit=False, reload=False)
    assert '+mode = "fixed"' in res.diff and "tarpit" in res.diff
