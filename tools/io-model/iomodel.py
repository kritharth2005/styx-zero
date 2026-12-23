"""Feature 4 reference model: the segmenter (§3.2) and the coalescer (§6).

Written from docs/features/04-data-plane-io.md as an oracle for the C++ in
src/styx/io/; it shares no code with it. Standard library only. The C++
must match its output byte for byte (§11, tests/io/vectors_test.cpp).

Where the specification leaves a choice open, the model follows the choice
recorded in docs/decisions/ (the coalescer's table key, see coalesce()).

This is test tooling: clear over fast.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

NEEDS_CSUM = 1
DATA_VALID = 2
GSO_NONE, GSO_TCPV4, GSO_TCPV6, GSO_UDP_L4 = 0, 1, 4, 5
TCP, UDP = 6, 17
FIN, PSH, ACK, CWR = 0x01, 0x08, 0x10, 0x80


# --- RFC 1071 ---------------------------------------------------------------

def ones_sum(data: bytes, start: int = 0) -> int:
    """The 16-bit ones' complement sum of big-endian words, odd tail padded
    with a zero byte, added to `start`; not folded to 16 bits."""
    if len(data) % 2:
        data += b"\0"
    return start + sum(struct.unpack(f"!{len(data) // 2}H", data))


def fold(s: int) -> int:
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def checksum(data: bytes, start: int = 0) -> int:
    """The Internet checksum (complemented), as the field's value."""
    return ~fold(ones_sum(data, start)) & 0xFFFF


def pseudo_sum(ip: bytes, v6: bool, proto: int, l4_len: int) -> int:
    if v6:
        return ones_sum(ip[8:40] + struct.pack("!IxxxB", l4_len, proto))
    return ones_sum(ip[12:20] + struct.pack("!xBH", proto, l4_len))


# --- Headers ----------------------------------------------------------------

@dataclass
class Vnet:
    flags: int = 0
    gso_type: int = GSO_NONE
    hdr_len: int = 0
    gso_size: int = 0
    csum_start: int = 0
    csum_offset: int = 0

    def pack(self) -> bytes:
        return struct.pack("<BBHHHH", self.flags, self.gso_type, self.hdr_len,
                           self.gso_size, self.csum_start, self.csum_offset)

    @staticmethod
    def parse(b: bytes, packet_len: int) -> Vnet | None:
        """§2.1: only the values the engine accepts."""
        v = Vnet(*struct.unpack("<BBHHHH", b))
        if v.flags not in (0, NEEDS_CSUM, DATA_VALID):
            return None
        if v.gso_type not in (GSO_NONE, GSO_TCPV4, GSO_TCPV6, GSO_UDP_L4):
            return None
        if v.gso_type != GSO_NONE and (v.flags != NEEDS_CSUM or v.gso_size == 0):
            return None
        if v.flags == NEEDS_CSUM and (v.csum_offset not in (6, 16) or
                                      v.csum_start + v.csum_offset + 2 > packet_len):
            return None
        return v


@dataclass
class Inner:
    v6: bool
    ihl: int           # IP header length
    total: int         # IP total length
    l4: int = 0        # TCP or UDP when its header is usable, else 0
    l4_hl: int = 0

    @property
    def hdrs(self) -> int:
        return self.ihl + self.l4_hl

    @property
    def payload(self) -> int:
        return self.total - self.hdrs


def parse_inner(p: bytes) -> Inner | None:
    """§7: the IP header must be sound; the transport header is used only
    when it is sound, the packet is no IPv4 fragment and (IPv6) it follows
    the fixed header directly."""
    if not p or len(p) > 0xFFFF:
        return None
    ver = p[0] >> 4
    if ver == 4:
        ihl = (p[0] & 15) * 4
        if len(p) < 20 or ihl < 20 or ihl > len(p):
            return None
        total = struct.unpack_from("!H", p, 2)[0]
        if total > len(p) or total < ihl:
            return None
        h = Inner(False, ihl, total)
        frag = struct.unpack_from("!H", p, 6)[0] & 0x3FFF  # MF and offset
        proto = p[9]
        if frag:
            return h
    elif ver == 6:
        if len(p) < 40:
            return None
        total = 40 + struct.unpack_from("!H", p, 4)[0]
        if total > len(p):
            return None
        h = Inner(True, 40, total)
        proto = p[6]
    else:
        return None
    seg = p[h.ihl:h.total]
    if proto == TCP and len(seg) >= 20:
        doff = (seg[12] >> 4) * 4
        if 20 <= doff <= len(seg):
            h.l4, h.l4_hl = TCP, doff
    elif proto == UDP and len(seg) >= 8:
        ulen = struct.unpack_from("!H", seg, 4)[0]
        if 8 <= ulen <= len(seg):
            h.l4, h.l4_hl = UDP, 8
    return h


def put16(b: bytearray, at: int, v: int) -> None:
    struct.pack_into("!H", b, at, v & 0xFFFF)


def put32(b: bytearray, at: int, v: int) -> None:
    struct.pack_into("!I", b, at, v & 0xFFFFFFFF)


def get32(b: bytes, at: int) -> int:
    return struct.unpack_from("!I", b, at)[0]


def ipv4_header_checksum(b: bytearray, ihl: int) -> None:
    put16(b, 10, 0)
    put16(b, 10, checksum(bytes(b[:ihl])))


# --- Segmenter (§3.1, §3.2) -------------------------------------------------

def padded_length(n: int, mtu: int) -> int:
    """Feature 1 §1.5 pad16: up to a multiple of 16, at most the MTU."""
    return max(n, min((n + 15) // 16 * 16, mtu))


def segment(vnet_bytes: bytes, p: bytes) -> list[bytes] | str:
    """The inner packets one TUN read becomes, before padding, or the
    error: "vnet_bad", "bad_header" or "not_segmentable"."""
    v = Vnet.parse(vnet_bytes, len(p))
    if v is None:
        return "vnet_bad"
    if v.gso_type == GSO_NONE:
        out = bytearray(p)
        if v.flags == NEEDS_CSUM:
            # The field holds the pseudo-header sum: summing over it finishes it.
            c = checksum(bytes(out[v.csum_start:]))
            if c == 0 and v.csum_offset == 6:
                c = 0xFFFF
            put16(out, v.csum_start + v.csum_offset, c)
        return [bytes(out)]
    h = parse_inner(p)
    if h is None or h.l4 == 0:
        return "not_segmentable"
    want = {GSO_TCPV4: (False, TCP), GSO_TCPV6: (True, TCP)}.get(v.gso_type)
    if (v.gso_type == GSO_UDP_L4 and h.l4 != UDP) or (want and want != (h.v6, h.l4)):
        return "bad_header"
    if v.csum_start != h.ihl or v.csum_offset != (16 if h.l4 == TCP else 6) or h.payload == 0:
        return "bad_header"

    segs = []
    count = (h.payload + v.gso_size - 1) // v.gso_size
    for i in range(count):
        body = p[h.hdrs + i * v.gso_size:min(h.hdrs + (i + 1) * v.gso_size, h.total)]
        s = bytearray(p[:h.hdrs]) + body
        if h.v6:
            put16(s, 4, len(s) - 40)
        else:
            put16(s, 2, len(s))
            put16(s, 4, struct.unpack_from("!H", p, 4)[0] + i)
            ipv4_header_checksum(s, h.ihl)
        t = h.ihl
        if h.l4 == TCP:
            put32(s, t + 4, get32(p, t + 4) + i * v.gso_size)
            if i != count - 1:
                s[t + 13] &= ~(FIN | PSH) & 0xFF
            if i != 0:
                s[t + 13] &= ~CWR & 0xFF
            at = t + 16
        else:
            put16(s, t + 4, 8 + len(body))
            at = t + 6
        put16(s, at, 0)
        c = checksum(bytes(s[t:]), pseudo_sum(bytes(s), h.v6, h.l4, len(s) - t))
        if c == 0 and h.l4 == UDP:
            c = 0xFFFF
        put16(s, at, c)
        segs.append(bytes(s))
    return segs


# --- Coalescer (§6) ---------------------------------------------------------

TABLE = 32


@dataclass
class Config:
    udp: bool = False
    single_flags: int = 0
    max_bytes: int = 65535
    max_segments: int = 64


@dataclass
class _Entry:
    age: int
    head: bytes
    h: Inner
    parts: list[bytes] = field(default_factory=list)
    gso: int = 0
    ack: int = 0
    next_seq: int = 0
    psh: bool = False
    closed: bool = False

    @property
    def ip_len(self) -> int:
        return self.h.total + sum(len(x) for x in self.parts)


def _key(p: bytes, h: Inner) -> tuple:
    addrs = p[8:40] if h.v6 else p[12:20]
    return (h.v6, h.l4, addrs, p[h.ihl:h.ihl + 4])


def _candidate(p: bytes, h: Inner, cfg: Config) -> bool:
    if h.l4 == 0 or h.payload == 0 or (not h.v6 and h.ihl != 20):
        return False
    if h.l4 == TCP:
        return p[h.ihl + 13] in (ACK, ACK | PSH)
    return cfg.udp and struct.unpack_from("!H", p, h.ihl + 4)[0] == h.total - h.ihl


def _ip_fields(p: bytes, v6: bool) -> tuple:
    if v6:  # traffic class (the flow label may differ) and hop limit
        return (p[0], p[1] >> 4, p[7])
    return (p[1], p[8], p[6] & 0xE0)  # TOS, TTL, the flag bits


def _can_merge(e: _Entry, p: bytes, h: Inner, cfg: Config) -> bool:
    if (e.closed or 1 + len(e.parts) >= cfg.max_segments or
            e.ip_len + h.payload > cfg.max_bytes or h.payload > e.gso):
        return False
    if _ip_fields(p, h.v6) != _ip_fields(e.head, e.h.v6):
        return False
    if h.l4 == TCP:
        t, et = h.ihl, e.h.ihl
        if h.l4_hl != e.h.l4_hl or p[t + 20:t + h.l4_hl] != e.head[et + 20:et + e.h.l4_hl]:
            return False
        if get32(p, t + 8) != e.ack or get32(p, t + 4) != e.next_seq:
            return False
    return True


def coalesce(packets: list[bytes], cfg: Config) -> list[tuple[bytes, bytes]]:
    """The TUN writes (vnet header, packet) for `packets` offered in order
    and then flushed.

    Decision (F4 M1): the table holds one entry per flow (version,
    addresses, protocol, ports); for TCP the acknowledgement number is a
    merge condition rather than part of the key, so a new acknowledgement
    writes the flow's entry and starts a new one. Writes come out in the
    same order as with the number in the key, except that the old entry is
    written when the new acknowledgement arrives instead of at the flush.
    """
    writes: list[tuple[bytes, bytes]] = []
    table: dict[tuple, _Entry] = {}
    clock = 0

    def single(p: bytes) -> None:
        writes.append((Vnet(flags=cfg.single_flags).pack(), p))

    def write(k: tuple) -> None:
        e = table.pop(k)
        if not e.parts:
            single(e.head)
            return
        h, ip_len = e.h, e.ip_len
        b = bytearray(e.head)
        if h.v6:
            put16(b, 4, ip_len - 40)
        else:
            put16(b, 2, ip_len)
            ipv4_header_checksum(b, h.ihl)
        t = h.ihl
        if h.l4 == TCP:
            if e.psh:
                b[t + 13] |= PSH
            at, gso_type = t + 16, (GSO_TCPV6 if h.v6 else GSO_TCPV4)
        else:
            put16(b, t + 4, ip_len - t)
            at, gso_type = t + 6, GSO_UDP_L4
        # CHECKSUM_PARTIAL: the folded pseudo-header sum, not complemented.
        put16(b, at, fold(pseudo_sum(bytes(b), h.v6, h.l4, ip_len - t)))
        vh = Vnet(NEEDS_CSUM, gso_type, h.hdrs, e.gso, t, at - t)
        writes.append((vh.pack(), bytes(b) + b"".join(e.parts)))

    for p in packets:
        h = parse_inner(p)
        assert h is not None, "the model is offered valid IP packets only"
        if not _candidate(p, h, cfg):
            if h.l4 and _key(p, h) in table:
                write(_key(p, h))
            single(p)
            continue
        k = _key(p, h)
        e = table.get(k)
        if e is not None:
            if _can_merge(e, p, h, cfg):
                e.parts.append(p[h.hdrs:h.total])
                if h.l4 == TCP:
                    e.next_seq = (e.next_seq + h.payload) & 0xFFFFFFFF
                    e.psh = e.closed = bool(p[h.ihl + 13] & PSH)
                e.closed = e.closed or h.payload < e.gso
                continue
            write(k)
        elif len(table) == TABLE:
            write(min(table, key=lambda x: table[x].age))
        e = _Entry(clock, p[:h.total], h, gso=h.payload)
        clock += 1
        if h.l4 == TCP:
            e.ack = get32(p, h.ihl + 8)
            e.next_seq = (get32(p, h.ihl + 4) + h.payload) & 0xFFFFFFFF
            e.closed = bool(p[h.ihl + 13] & PSH)
        table[k] = e
    for k in sorted(table, key=lambda x: table[x].age):
        write(k)
    return writes
