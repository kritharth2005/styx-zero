#!/usr/bin/env python3
"""Generate the Feature 6 golden vectors (section 9): section 5 messages and
ICMPv4 / ICMPv6 "packet too big" (section 4.1), written from the document
with the standard library only, not from the C++.

Writes tests/vectors/pmtu/generated/pmtu_vectors.hpp (constexpr hex strings
in namespace styx::vectors::pmtu). Never edit the output by hand.

Usage: gen_vectors.py          write the file
       gen_vectors.py --check  exit 1 if it is stale
"""

from __future__ import annotations

import pathlib
import struct
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
OUT = REPO / "tests" / "vectors" / "pmtu" / "generated" / "pmtu_vectors.hpp"


# -- section 5 -------------------------------------------------------------
def ctl(kind: int, size: int, token: int, total: int | None = None) -> bytes:
    head = bytes([0xF1, kind]) + struct.pack("<HIQ", size, 0, token)
    n = total if total is not None else (size if kind == 2 else 16)
    return head + bytes(n - 16)


CTL_VALID = [
    ("hello", ctl(1, 16, 0x0123456789ABCDEF), 1, 16, 0x0123456789ABCDEF),
    ("ack", ctl(3, 1400, 0xFEDCBA9876543210), 3, 1400, 0xFEDCBA9876543210),
    ("probe_40", ctl(2, 40, 7), 2, 40, 7),
    ("probe_1420", ctl(2, 1420, 1 << 63), 2, 1420, 1 << 63),
]


def corrupt(b: bytes, i: int, v: int) -> bytes:
    return b[:i] + bytes([v]) + b[i + 1:]


CTL_INVALID = [
    ("marker", corrupt(ctl(1, 16, 1), 0, 0xF2)),
    ("type_0", corrupt(ctl(1, 16, 1), 1, 0)),
    ("type_4", corrupt(ctl(1, 16, 1), 1, 4)),
    ("reserved", corrupt(ctl(1, 16, 1), 5, 1)),
    ("hello_size", ctl(1, 17, 1, 16)),
    ("hello_long", ctl(1, 16, 1, 32)),
    ("ack_long", ctl(3, 1400, 1, 32)),
    ("ack_size_small", ctl(3, 15, 1)),
    ("probe_size_mismatch", ctl(2, 48, 1, 40)),
    ("probe_padding", corrupt(ctl(2, 40, 1), 39, 1)),
    ("short", ctl(1, 16, 1)[:15]),
]


# -- section 4.1 -----------------------------------------------------------
def csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(payload: bytes, proto: int, src: bytes, dst: bytes, frag: int = 0x4000) -> bytes:
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, frag, 64, proto, 0, src, dst)
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload


def ipv6(payload: bytes, nh: int, src: bytes, dst: bytes) -> bytes:
    return struct.pack("!IHBB16s16s", 0x60000000, len(payload), nh, 64, src, dst) + payload


def fill(n: int, salt: int = 0) -> bytes:
    return bytes((i * 11 + salt) & 0xFF for i in range(n))


def ptb4(pkt: bytes, e: int) -> bytes:
    quote = pkt[:576 - 28]
    icmp = struct.pack("!BBHHH", 3, 4, 0, 0, e) + quote
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    src, dst = pkt[12:16], pkt[16:20]
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0xC0, 20 + len(icmp), 0, 0, 64, 1, 0, dst, src)
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + icmp


def ptb6(pkt: bytes, e: int) -> bytes:
    quote = pkt[:1280 - 48]
    src, dst = pkt[8:24], pkt[24:40]
    icmp = struct.pack("!BBHI", 2, 0, 0, max(e, 1280)) + quote
    pseudo = dst + src + struct.pack("!I3xB", len(icmp), 58)
    icmp = icmp[:2] + struct.pack("!H", csum(pseudo + icmp)) + icmp[4:]
    return struct.pack("!IHBB16s16s", 0x60000000, len(icmp), 58, 64, dst, src) + icmp


A4, B4 = bytes([10, 77, 0, 1]), bytes([10, 77, 0, 2])
A6 = bytes.fromhex("fd77" + "00" * 13 + "01")
B6 = bytes.fromhex("fd77" + "00" * 13 + "02")
TCP = struct.pack("!HHIIBBHHH", 40000, 5201, 1, 0, 0x50, 0x10, 65535, 0, 0)
UDP = struct.pack("!HHHH", 40000, 5201, 8, 0)


def ptb_cases():
    big4 = ipv4(TCP + fill(1460), 6, A4, B4)
    small4 = ipv4(UDP + fill(300, 1), 17, A4, B4)
    echo4 = ipv4(bytes([8, 0, 0, 0, 0, 1, 0, 1]) + fill(1400, 2), 1, A4, B4)
    big6 = ipv6(UDP + fill(1392, 3), 17, A6, B6)
    echo6 = ipv6(bytes([128, 0, 0, 0, 0, 1, 0, 1]) + fill(1400, 4), 58, A6, B6)
    yes = [
        ("v4_tcp_1500", big4, 1380, ptb4(big4, 1380)),
        ("v4_udp_small_quote_all", small4, 280, ptb4(small4, 280)),
        ("v4_echo_request", echo4, 1300, ptb4(echo4, 1300)),
        ("v6_udp_1440", big6, 1300, ptb6(big6, 1300)),
        ("v6_mtu_floor_1280", big6, 1200, ptb6(big6, 1200)),
        ("v6_echo_request", echo6, 1350, ptb6(echo6, 1350)),
    ]
    no = [
        ("v4_icmp_error", ipv4(bytes([3, 1, 0, 0, 0, 0, 0, 0]) + fill(1400), 1, A4, B4), 1300),
        ("v4_non_first_fragment", ipv4(fill(1400), 17, A4, B4, frag=0x00B9), 1300),
        ("v4_multicast_dst", ipv4(UDP + fill(1400), 17, A4, bytes([239, 1, 2, 3])), 1300),
        ("v4_broadcast_dst", ipv4(UDP + fill(1400), 17, A4, bytes([255] * 4)), 1300),
        ("v4_unspecified_src", ipv4(UDP + fill(1400), 17, bytes(4), B4), 1300),
        ("v4_bad_header", corrupt(big4, 0, 0x44), 1300),
        ("v6_icmp_error", ipv6(bytes([1, 0, 0, 0, 0, 0, 0, 0]) + fill(1400), 58, A6, B6), 1300),
        ("v6_fragment", ipv6(bytes([17, 0, 0, 1, 0, 0, 0, 9]) + fill(1400), 44, A6, B6), 1300),
        ("v6_multicast_dst", ipv6(UDP + fill(1400), 17, A6, bytes.fromhex("ff02" + "00" * 13 + "01")), 1300),
        ("v6_unspecified_src", ipv6(UDP + fill(1400), 17, bytes(16), B6), 1300),
    ]
    return yes, no


def render() -> str:
    yes, no = ptb_cases()
    L = ["// Generated by tools/pmtu-model/gen_vectors.py. Do not edit: change the",
         "// generator and regenerate (docs/ENGINEERING.md, Testing).",
         "#pragma once", "", "#include <array>", "#include <cstdint>", "#include <string_view>", "",
         "// NOLINTBEGIN(readability-identifier-naming)", "namespace styx::vectors::pmtu {", "",
         "struct CtlValid { std::string_view name; std::string_view bytes; unsigned kind; unsigned size; std::uint64_t token; };",
         f"inline constexpr std::array<CtlValid, {len(CTL_VALID)}> ctl_valid = {{{{"]
    L += [f'    {{"{n}", "{b.hex()}", {k}, {s}, {t}ULL}},' for n, b, k, s, t in CTL_VALID]
    L += ["}};", "struct CtlInvalid { std::string_view name; std::string_view bytes; };",
          f"inline constexpr std::array<CtlInvalid, {len(CTL_INVALID)}> ctl_invalid = {{{{"]
    L += [f'    {{"{n}", "{b.hex()}"}},' for n, b in CTL_INVALID]
    L += ["}};", "struct Ptb { std::string_view name; std::string_view packet; unsigned e; std::string_view ptb; };",
          f"inline constexpr std::array<Ptb, {len(yes) + len(no)}> ptb = {{{{"]
    L += [f'    {{"{n}", "{p.hex()}", {e}, "{o.hex()}"}},' for n, p, e, o in yes]
    L += [f'    {{"{n}", "{p.hex()}", {e}, ""}},' for n, p, e in no]
    L += ["}};", "", "} // namespace styx::vectors::pmtu", "// NOLINTEND(readability-identifier-naming)", ""]
    return "\n".join(L)


def main() -> int:
    text = render()
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text() != text:
            print(f"{OUT} is stale: run tools/pmtu-model/gen_vectors.py", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
