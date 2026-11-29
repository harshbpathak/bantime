import ipaddress
import json
import struct

from bantime import logparse, nflog, nft


# ---------------------------------------------------------------- sshd / kernel log lines
def test_sshd_failed_password_lines():
    g = logparse.parse_sshd("Nov  2 10:00:01 host sshd[123]: Failed password for root from 203.0.113.7 port 51234 ssh2")
    assert (g.ip, g.port, g.user, g.count) == ("203.0.113.7", 51234, "root", 1)
    g = logparse.parse_sshd("sshd[9]: Failed password for invalid user admin from 2001:db8::1 port 2 ssh2")
    assert (g.ip, g.user) == ("2001:db8::1", "admin")
    g = logparse.parse_sshd("host sshd-session[77]: Failed keyboard-interactive/pam for invalid user x from 198.51.100.2 port 9 ssh2")
    assert g.ip == "198.51.100.2"


def test_sshd_repeated_message_counts():
    g = logparse.parse_sshd("sshd[1]: message repeated 3 times: [ Failed password for root from 203.0.113.7 port 5 ssh2]")
    assert g.count == 3


def test_sshd_non_guess_lines_ignored():
    for line in [
        "sshd[1]: Invalid user admin from 203.0.113.7 port 5",
        "sshd[1]: Failed none for invalid user admin from 203.0.113.7 port 5 ssh2",
        "sshd[1]: Failed publickey for root from 203.0.113.7 port 5 ssh2",
        "sshd[1]: Accepted password for labuser from 10.0.0.1 port 5 ssh2",
        "cron[2]: Failed password for root from 203.0.113.7 port 5 ssh2",
    ]:
        assert logparse.parse_sshd(line) is None, line


def test_kernel_log_line():
    line = ("Nov  2 10:00:01 host kernel: bantime-knock IN=eth0 OUT= MAC=aa SRC=203.0.113.7 DST=192.0.2.1 "
            "LEN=60 TOS=0x00 PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 SYN")
    k = logparse.parse_kernel(line)
    assert (k.ip, k.sport, k.dport) == ("203.0.113.7", 40000, 22)
    assert logparse.parse_kernel("random line SRC=1.2.3.4") is None


# ---------------------------------------------------------------- NFLOG netlink parsing
def _ipv4_syn(src: str, sport: int, dport: int) -> bytes:
    hdr = bytearray(20)
    hdr[0] = 0x45
    hdr[9] = 6
    hdr[12:16] = ipaddress.IPv4Address(src).packed
    hdr[16:20] = ipaddress.IPv4Address("192.0.2.1").packed
    return bytes(hdr) + struct.pack("!HH", sport, dport) + b"\0" * 16


def _ipv6_syn(src: str, sport: int, dport: int) -> bytes:
    hdr = bytearray(40)
    hdr[0] = 0x60
    hdr[6] = 6
    hdr[8:24] = ipaddress.IPv6Address(src).packed
    return bytes(hdr) + struct.pack("!HH", sport, dport) + b"\0" * 16


def _nflog_msg(payload: bytes, prefix: bytes = b"") -> bytes:
    attrs = nflog._attr(nflog.NFULA_PAYLOAD, payload)
    if prefix:
        attrs += nflog._attr(nflog.NFULA_PREFIX, prefix + b"\0")
    body = struct.pack("=BBH", 2, 0, 0) + attrs
    msg_type = (nflog.NFNL_SUBSYS_ULOG << 8) | nflog.NFULNL_MSG_PACKET
    return nflog.NLMSG_HDR.pack(nflog.NLMSG_HDR.size + len(body), msg_type, 0, 0, 0) + body


def test_nflog_parses_v4_and_v6_in_one_buffer():
    buf = _nflog_msg(_ipv4_syn("203.0.113.7", 40000, 22), b"x") + _nflog_msg(_ipv6_syn("2001:db8::7", 41000, 22))
    pkts = list(nflog.parse_messages(buf))
    assert [(p.src, p.sport, p.dport) for p in pkts] == [("203.0.113.7", 40000, 22), ("2001:db8::7", 41000, 22)]
    assert pkts[0].prefix == "x"


def test_nflog_config_messages_are_well_formed():
    attr = nflog.mode_attr(128)
    length, atype = struct.unpack_from("=HH", attr)
    assert atype == nflog.NFULA_CFG_MODE and length == 4 + 6 and len(attr) == 12
    assert struct.unpack_from("!IBB", attr, 4) == (128, nflog.NFULNL_COPY_PACKET, 0)
    msg = nflog._config_msg(7, attr, 2)
    total, mtype, flags, seq, _ = nflog.NLMSG_HDR.unpack_from(msg)
    assert total == len(msg) and mtype == (4 << 8) | 1 and seq == 2
    assert struct.unpack_from("!H", msg, 16 + 2)[0] == 7    # nfgenmsg res_id = group, big endian


def test_nflog_ignores_non_tcp_and_garbage():
    udp = bytearray(_ipv4_syn("203.0.113.7", 1, 22))
    udp[9] = 17
    assert list(nflog.parse_messages(_nflog_msg(bytes(udp)))) == []
    assert list(nflog.parse_messages(b"\x01\x02")) == []


# ---------------------------------------------------------------- nftables
def test_ruleset_contains_the_contract():
    r = nft.render_ruleset(ssh_port=22, tarpit_port=2222, trusted=["10.0.0.0/8", "2001:db8::/32"], nflog_group=7)
    assert "table inet bantime" in r
    assert "elements = { 10.0.0.0/8 }" in r and "elements = { 2001:db8::/32 }" in r
    assert "priority -160" in r                       # knock log runs before NAT and filter
    assert "ip saddr != @trusted4 log group 7" in r   # trusted never logged
    assert "ip saddr @tarpit4 tcp dport 22 redirect to :2222" in r
    assert "ip saddr @ban4 tcp dport 22 drop" in r
    assert r.index("@trusted4 tcp dport 22 accept") < r.index("@ban4 tcp dport 22 drop")
    assert "tcp dport 2222 ct status dnat accept" in r  # tarpit only via redirect


def test_ruleset_kernel_log_fallback():
    r = nft.render_ruleset(trusted=[], log_prefix="bantime-knock")
    assert 'log prefix "bantime-knock " level info' in r


class Recorder:
    def __init__(self, sets=None):
        self.calls = []
        self.sets = sets or {}

    def __call__(self, args, stdin=None):
        self.calls.append((args, stdin))
        if args[:2] == ["-j", "list"]:
            name = args[-1]
            elems = [{"elem": {"val": a, "timeout": 100, "expires": e}} for a, e in self.sets.get(name, [])]
            return json.dumps({"nftables": [{"metainfo": {}}, {"set": {"name": name, "elem": elems}}]})
        return ""


def test_apply_moves_between_sets_atomically():
    rec = Recorder()
    script = nft.Nft(rec).apply("198.51.100.7", "tarpit", 240)
    assert rec.calls[0][0] == ["-f", "-"]
    lines = script.strip().splitlines()
    assert lines[-1] == "add element inet bantime tarpit4 { 198.51.100.7 timeout 240000ms }"
    assert "delete element inet bantime ban4 { 198.51.100.7 }" in lines


def test_apply_ipv6_uses_v6_sets_and_min_timeout():
    script = nft.Nft(Recorder()).apply("2001:db8::7", "ban", 0.2)
    assert "ban6 { 2001:db8::7 timeout 1000ms }" in script


def test_kill_switch_revert():
    rec = Recorder({"tarpit4": [("198.51.100.1", 200)], "ban4": [("198.51.100.2", 5000), ("198.51.100.3", 100)],
                    "tarpit6": [], "ban6": []})
    changed = nft.Nft(rec).revert_to_default(600)
    assert changed == 2   # the tarpitted one and the 5000 s ban; the 100 s ban is already within default
    scripts = [s for a, s in rec.calls if a == ["-f", "-"]]
    assert any("ban4 { 198.51.100.1 timeout 200000ms }" in s for s in scripts)
    assert any("ban4 { 198.51.100.2 timeout 600000ms }" in s for s in scripts)


def test_parse_set_json_real_nft_output():
    real = ('{"nftables": [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}}, '
            '{"set": {"family": "inet", "name": "ban4", "table": "t", "type": "ipv4_addr", "handle": 4, "flags": ["timeout"], '
            '"elem": [{"elem": {"val": "5.6.7.8", "timeout": 1, "expires": 1}}]}}]}')
    assert nft.parse_set_json(real) == [nft.Element("5.6.7.8", 1.0)]
