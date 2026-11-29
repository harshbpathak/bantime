"""init --salt-file, lab findtime scaling, segment rules built without the network."""
from __future__ import annotations

import os

import pytest

from bantime import cli, install, provision
from bantime import config as C

from .conftest import SALT


def jail_for(scale: float) -> str:
    cfg = C.Config()
    cfg.policy.time_scale = scale
    return install.jail_local(cfg, backend="systemd", logpath=None)


def test_findtime_real_host_unchanged():
    assert "findtime = 10m\n" in jail_for(1.0)


def test_findtime_scaled_in_the_lab():
    assert "findtime = 300\n" in jail_for(2.0)           # 600 s / 2
    lab = jail_for(360.0)                                 # 600 s / 360 rounds to 2, floored
    assert f"findtime = {install.LAB_FINDTIME_FLOOR}\n" in lab and "bantime  = 2\n" in lab


def test_salt_mode_check():
    assert install.salt_mode_problem(0o100600) is None
    assert install.salt_mode_problem(0o100400) is None
    assert install.salt_mode_problem(0o100644)[0] == "refuse"
    assert install.salt_mode_problem(0o100602)[0] == "refuse"
    assert install.salt_mode_problem(0o100640)[0] == "warn"


@pytest.mark.skipif(os.name != "posix", reason="file modes")
def test_read_salt_file_refuses_world_readable(tmp_path):
    f = tmp_path / "fleet.salt"
    f.write_text("a" * 64 + "\n")
    os.chmod(f, 0o644)
    with pytest.raises(ValueError, match="chmod 600"):
        install.read_salt_file(f)
    os.chmod(f, 0o600)
    assert install.read_salt_file(f) == ("a" * 64, [])


def test_init_salt_file_installs_salt(tmp_path, monkeypatch):
    monkeypatch.setattr(install, "salt_mode_problem", lambda mode: None)  # Windows has no 0600
    f = tmp_path / "fleet.salt"
    f.write_text("b" * 64 + "\n")
    root = tmp_path / "root"
    rc = cli.main(["init", "--root", str(root), "--flagsmith-url", "http://f.example", "--env-key", "ser.x",
                   "--salt-file", str(f), "--auth-log", "journal", "--no-trust-ssh-client"])
    assert rc == 0
    assert (root / "etc/bantime/salt").read_text().strip() == "b" * 64


def test_init_salt_file_too_short_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(install, "salt_mode_problem", lambda mode: None)
    f = tmp_path / "fleet.salt"
    f.write_text("short\n")
    rc = cli.main(["init", "--root", str(tmp_path / "root"), "--flagsmith-url", "http://f.example",
                   "--env-key", "ser.x", "--salt-file", str(f), "--auth-log", "journal"])
    assert rc != 0 and not (tmp_path / "root/etc/bantime/salt").exists()


def test_init_salt_and_salt_file_are_exclusive(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["init", "--root", str(tmp_path), "--flagsmith-url", "http://f", "--env-key", "ser.x",
                  "--salt", "c" * 64, "--salt-file", "x"])


def test_init_warns_when_replacing_a_different_salt(tmp_path):
    (tmp_path / "etc/bantime").mkdir(parents=True)
    (tmp_path / "etc/bantime/salt").write_text("k" * 64)
    plan = install.plan(tmp_path, C.Config(), salt="z" * 64, auth_log="journal", trust_ssh_client=False)
    assert plan.replaced_salt and plan.salt == "z" * 64
    same = install.plan(tmp_path, C.Config(), salt="k" * 64, auth_log="journal", trust_ssh_client=False)
    assert not same.replaced_salt


def test_trusted_segment_matches_only_hashed_networks():
    hashes = provision.trusted_net_hashes(SALT, ["172.29.0.0/23", "192.0.2.7/32"])
    conds = provision.trusted_rules(hashes)[0]["rules"][0]["conditions"]
    assert all(c["property"] == provision.TRAIT_NET_PLAIN and c["operator"] == "IN" for c in conds)
    assert not any(c["property"] == "bt_trusted" for c in conds)
    assert sorted(",".join(c["value"] for c in conds).split(",")) == hashes
    many = [f"net24:{i:032x}" for i in range(provision.IN_CHUNK + 1)]
    assert len(provision.trusted_rules(many)[0]["rules"][0]["conditions"]) == 2
    empty = provision.trusted_rules([])[0]["rules"][0]["conditions"]
    assert empty == [{"property": provision.TRAIT_NET_PLAIN, "operator": "IN", "value": ""}]


def test_production_segment_is_the_default_group():
    cond = provision.production_rules()[0]["rules"][0]["conditions"][0]
    assert cond["property"] == "bt_host_group" and cond["value"] == C.ExperimentSettings().host_group
