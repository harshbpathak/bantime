import re

import pytest

from bantime import identity as I
from bantime import policy as P

from .conftest import SALT


def test_identity_is_salted_hash_not_raw_ip():
    ident = I.ip_identity(SALT, "203.0.113.7")
    assert re.fullmatch(r"ip:[0-9a-f]{32}", ident)
    assert "203" not in ident and "113" not in ident


def test_identity_stable_and_salt_dependent():
    assert I.ip_identity(SALT, "203.0.113.7") == I.ip_identity(SALT, "203.0.113.7")
    assert I.ip_identity(SALT, "203.0.113.7") != I.ip_identity(b"another-salt-another-salt-0000000", "203.0.113.7")
    assert I.ip_identity(SALT, "203.0.113.7") != I.ip_identity(SALT, "203.0.113.8")


def test_ipv4_mapped_ipv6_normalises():
    assert I.ip_identity(SALT, "::ffff:203.0.113.7") == I.ip_identity(SALT, "203.0.113.7")


def test_net24_groups_a_slash24_and_ipv6_slash64():
    a = I.net_identity(SALT, "198.51.100.1")
    b = I.net_identity(SALT, "198.51.100.254")
    c = I.net_identity(SALT, "198.51.101.1")
    assert a == b != c and a.startswith("net24:")
    assert I.network_of("2001:db8:1:2::5") == "2001:db8:1:2::/64"
    assert I.net_identity(SALT, "2001:db8:1:2::5") == I.net_identity(SALT, "2001:db8:1:2:ffff::1")


def test_ip_and_net_hashes_never_collide_by_label():
    # the /24 hash of 198.51.100.0 must not equal the IP hash of that address
    assert I.ip_identity(SALT, "198.51.100.0")[3:] != I.net_identity(SALT, "198.51.100.0")[6:]


def test_salt_roundtrip_and_permissions(tmp_path):
    p = tmp_path / "salt"
    s = I.write_salt(p)
    assert I.load_salt(p) == s.encode()
    (tmp_path / "short").write_text("abc")
    with pytest.raises(ValueError):
        I.load_salt(tmp_path / "short")


@pytest.mark.parametrize("value,mode,seconds", [
    ('{"mode":"ban","seconds":600}', "ban", 600),
    ({"mode": "tarpit", "seconds": 86400}, "tarpit", 86400),
    ('{"mode":"allow"}', "allow", 0),
])
def test_policy_parse(value, mode, seconds):
    p = P.parse(value)
    assert (p.mode, p.seconds) == (mode, seconds)


@pytest.mark.parametrize("bad", [None, "", "not json", "[]", '{"mode":"nuke","seconds":1}',
                                 '{"mode":"ban"}', '{"mode":"ban","seconds":0}', '{"mode":"ban","seconds":true}',
                                 '{"mode":"ban","seconds":99999999}'])
def test_policy_rejects_bad_values(bad):
    with pytest.raises(P.PolicyError):
        P.parse(bad)


def test_arms_are_valid_and_control_is_fail2ban_default():
    for v in P.ARMS.values():
        P.parse(v)
    assert P.ARMS[P.CONTROL] == {"mode": "ban", "seconds": 600}


def test_human_seconds():
    assert P.human_seconds(600) == "10m" and P.human_seconds(86400) == "1d" and P.human_seconds(7) == "7s"
