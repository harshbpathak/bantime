"""A minimal NFLOG reader over netlink, in pure Python (Linux only, needs CAP_NET_ADMIN).

The nftables rule `tcp dport 22 tcp flags & (syn|ack) == syn log group 7` copies the
headers of every new SSH connection attempt to netlink group 7, including attempts that a
later rule drops (banned) or redirects (tarpit). This module binds to that group and yields
(source address, source port, destination port) per packet.
"""

from __future__ import annotations

import errno
import ipaddress
import socket
import struct
from dataclasses import dataclass
from typing import Iterator

AF_NETLINK = 16
NETLINK_NETFILTER = 12
NFNL_SUBSYS_ULOG = 4
NFULNL_MSG_PACKET = 0
NFULNL_MSG_CONFIG = 1
NFULA_CFG_CMD = 1
NFULA_CFG_MODE = 2
NFULNL_CFG_CMD_BIND = 1
NFULNL_COPY_PACKET = 2
NFULA_PAYLOAD = 9
NFULA_PREFIX = 10
NLM_F_REQUEST = 1
NLM_F_ACK = 4
NLMSG_ERROR = 2
NLMSG_HDR = struct.Struct("=IHHII")
NLA_HDR = struct.Struct("=HH")
IPPROTO_TCP = 6


@dataclass(frozen=True)
class Packet:
    src: str
    sport: int
    dport: int
    prefix: str = ""


def _attr(attr_type: int, data: bytes) -> bytes:
    length = NLA_HDR.size + len(data)
    pad = (4 - length % 4) % 4
    return NLA_HDR.pack(length, attr_type) + data + b"\0" * pad


def mode_attr(copy_range: int) -> bytes:
    """NFULA_CFG_MODE: struct nfulnl_msg_config_mode { __be32 copy_range; __u8 copy_mode; __u8 _pad; }"""
    return _attr(NFULA_CFG_MODE, struct.pack("!IBB", copy_range, NFULNL_COPY_PACKET, 0))


def _config_msg(group: int, attrs: bytes, seq: int, family: int = 0) -> bytes:
    nfgen = struct.pack("=BBH", family, 0, socket.htons(group))
    body = nfgen + attrs
    msg_type = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG
    return NLMSG_HDR.pack(NLMSG_HDR.size + len(body), msg_type, NLM_F_REQUEST | NLM_F_ACK, seq, 0) + body


def parse_ip_packet(data: bytes) -> tuple[str, int, int] | None:
    """(src, sport, dport) from a raw IPv4/IPv6 packet carrying TCP, else None."""
    if not data:
        return None
    version = data[0] >> 4
    if version == 4 and len(data) >= 20:
        ihl = (data[0] & 0x0F) * 4
        if data[9] != IPPROTO_TCP or len(data) < ihl + 4:
            return None
        src = str(ipaddress.IPv4Address(data[12:16]))
        sport, dport = struct.unpack("!HH", data[ihl:ihl + 4])
        return src, sport, dport
    if version == 6 and len(data) >= 44:
        if data[6] != IPPROTO_TCP:  # extension headers are not followed; SSH SYNs rarely carry them
            return None
        src = str(ipaddress.IPv6Address(data[8:24]))
        sport, dport = struct.unpack("!HH", data[40:44])
        return src, sport, dport
    return None


def parse_messages(buf: bytes) -> Iterator[Packet]:
    """Parse one recv() buffer of netlink messages into packets."""
    offset = 0
    while offset + NLMSG_HDR.size <= len(buf):
        length, msg_type, _flags, _seq, _pid = NLMSG_HDR.unpack_from(buf, offset)
        if length < NLMSG_HDR.size:
            break
        end = min(offset + length, len(buf))  # a truncated message must not read past the buffer
        if msg_type == ((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET):
            pos = offset + NLMSG_HDR.size + 4  # skip nfgenmsg
            payload = b""
            prefix = ""
            while pos + NLA_HDR.size <= end:
                alen, atype = NLA_HDR.unpack_from(buf, pos)
                if alen < NLA_HDR.size:
                    break
                atype &= 0x3FFF
                value = buf[pos + NLA_HDR.size: pos + alen]
                if atype == NFULA_PAYLOAD:
                    payload = value
                elif atype == NFULA_PREFIX:
                    prefix = value.rstrip(b"\0").decode(errors="replace")
                pos += (alen + 3) & ~3
            parsed = parse_ip_packet(payload)
            if parsed:
                yield Packet(parsed[0], parsed[1], parsed[2], prefix)
        offset += (length + 3) & ~3


class NflogReader:
    def __init__(self, group: int, copy_range: int = 128, rcvbuf: int = 4 << 20):
        self.group = group
        self.sock = socket.socket(AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        except OSError:
            pass
        self.sock.bind((0, 0))
        self._request(_config_msg(group, _attr(NFULA_CFG_CMD, struct.pack("=B", NFULNL_CFG_CMD_BIND)), 1))
        self._request(_config_msg(group, mode_attr(copy_range), 2))

    def _request(self, msg: bytes) -> None:
        self.sock.send(msg)
        reply = self.sock.recv(4096)
        _len, msg_type, _f, _s, _p = NLMSG_HDR.unpack_from(reply, 0)
        if msg_type == NLMSG_ERROR:
            (err,) = struct.unpack_from("=i", reply, NLMSG_HDR.size)
            if err != 0:
                raise OSError(-err, f"nflog config for group {self.group} failed: {errno.errorcode.get(-err, err)}")

    def fileno(self) -> int:
        return self.sock.fileno()

    def read(self) -> list[Packet]:
        buf = self.sock.recv(1 << 16)
        return list(parse_messages(buf))

    def close(self) -> None:
        self.sock.close()
