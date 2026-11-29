"""NFLOG netlink parsing from hand-built message bytes, and the reader over a fake socket."""
import errno
import socket
import struct

import pytest

from bantime import nflog as N

PKT_TYPE = (N.NFNL_SUBSYS_ULOG << 8) | N.NFULNL_MSG_PACKET


def ipv4_syn(src="198.51.100.7", sport=40000, dport=22, ihl=5, proto=6):
    hdr = bytes([0x40 | ihl, 0]) + struct.pack("!H", 20 * 4) + b"\0" * 5 + bytes([proto]) + b"\0\0"
    hdr += socket.inet_aton(src) + socket.inet_aton("192.0.2.1") + b"\0" * (ihl * 4 - 20)
    return hdr + struct.pack("!HH", sport, dport) + b"\0" * 16


def ipv6_syn(src="2001:db8::7", sport=50000, dport=22, nxt=6):
    hdr = bytes([0x60, 0, 0, 0]) + struct.pack("!HBB", 20, nxt, 64)
    hdr += socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    return hdr + struct.pack("!HH", sport, dport) + b"\0" * 16


def message(attrs, msg_type=PKT_TYPE, family=2):
    body = struct.pack("=BBH", family, 0, socket.htons(7)) + attrs
    return N.NLMSG_HDR.pack(N.NLMSG_HDR.size + len(body), msg_type, 0, 0, 0) + body


def packet_msg(payload, prefix=None):
    attrs = N._attr(1, b"\x08\x00\x01\x00")              # NFULA_PACKET_HDR, ignored
    if prefix is not None:
        attrs += N._attr(N.NFULA_PREFIX, prefix.encode() + b"\0")
    attrs += N._attr(N.NFULA_PAYLOAD, payload)
    return message(attrs)


def test_ipv4_and_ipv6_packets_in_one_buffer():
    buf = packet_msg(ipv4_syn(), prefix="bantime-knock") + packet_msg(ipv6_syn())
    assert list(N.parse_messages(buf)) == [
        N.Packet("198.51.100.7", 40000, 22, "bantime-knock"),
        N.Packet("2001:db8::7", 50000, 22, ""),
    ]


def test_ip_options_respected():
    assert N.parse_ip_packet(ipv4_syn(ihl=6, sport=1234, dport=2222)) == ("198.51.100.7", 1234, 2222)


def test_nested_flag_is_masked_and_padding_handled():
    payload = ipv4_syn()[:41]                              # odd length forces padding
    attr = N.NLA_HDR.pack(4 + len(payload), N.NFULA_PAYLOAD | 0x8000) + payload + b"\0" * 3
    assert [p.src for p in N.parse_messages(message(attr))] == ["198.51.100.7"]


def test_non_tcp_and_other_messages_are_skipped():
    buf = (packet_msg(ipv4_syn(proto=17)) + packet_msg(ipv6_syn(nxt=17))
           + message(b"", msg_type=N.NLMSG_ERROR) + packet_msg(b"") + packet_msg(b"\x45\x00"))
    assert list(N.parse_messages(buf)) == []


def test_truncated_message_does_not_raise():
    # recv() can return a cut message (MSG_TRUNC); parsing it used to raise struct.error
    good = packet_msg(ipv4_syn())
    cut = packet_msg(ipv4_syn(src="203.0.113.9"))[:30]
    assert [p.src for p in N.parse_messages(good + cut)] == ["198.51.100.7"]


def test_zero_length_header_stops_parsing():
    assert list(N.parse_messages(N.NLMSG_HDR.pack(0, PKT_TYPE, 0, 0, 0) + b"\0" * 40)) == []


def test_config_messages():
    m = N._config_msg(7, N.mode_attr(128), seq=2)
    length, mtype, flags, seq, _ = N.NLMSG_HDR.unpack_from(m)
    assert length == len(m) and mtype == (N.NFNL_SUBSYS_ULOG << 8) | N.NFULNL_MSG_CONFIG
    assert flags == N.NLM_F_REQUEST | N.NLM_F_ACK and seq == 2
    assert m[16:20] == b"\x00\x00\x00\x07"                 # family 0, version 0, group big-endian
    alen, atype = N.NLA_HDR.unpack_from(m, 20)
    assert (alen, atype) == (10, N.NFULA_CFG_MODE) and m[24:30] == b"\x00\x00\x00\x80\x02\x00"


class FakeNetlink:
    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []
        self.bound = None

    def setsockopt(self, *a):
        pass

    def bind(self, addr):
        self.bound = addr

    def send(self, msg):
        self.sent.append(msg)

    def recv(self, n):
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    def fileno(self):
        return 3

    def close(self):
        pass


def ack(err=0):
    return N.NLMSG_HDR.pack(36, N.NLMSG_ERROR, 0, 1, 0) + struct.pack("=i", err) + b"\0" * 16


def reader_with(monkeypatch, replies):
    fake = FakeNetlink(replies)
    monkeypatch.setattr(N.socket, "socket", lambda *a: fake)
    return N.NflogReader(7), fake


def test_reader_binds_group_and_reads_packets(monkeypatch):
    r, fake = reader_with(monkeypatch, [ack(), ack(), packet_msg(ipv4_syn())])
    assert fake.bound == (0, 0) and len(fake.sent) == 2
    assert r.read() == [N.Packet("198.51.100.7", 40000, 22, "")]


def test_reader_config_error_raises(monkeypatch):
    with pytest.raises(OSError) as exc:
        reader_with(monkeypatch, [ack(-errno.EPERM)])
    assert exc.value.errno == errno.EPERM
