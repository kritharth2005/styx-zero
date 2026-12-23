#!/usr/bin/env python3
"""Generate the Feature 4 segmenter and coalescer vectors (§11, M1).

Every input is built here from fixed values, so the output is
deterministic. A vector is never edited by hand: if one is wrong, fix this
generator or iomodel.py and say why in the commit.

Writes tests/vectors/io/{segment,coalesce}.json and renders each as
tests/vectors/io/generated/io_<name>.hpp (constexpr hex strings in
namespace styx::vectors::io_<name>), so the C++ test needs no JSON parser.

Usage: tools/io-model/gen_io_vectors.py          write the files
       tools/io-model/gen_io_vectors.py --check  exit 1 if any file is stale
"""

from __future__ import annotations

import json
import pathlib
import struct
import sys

import iomodel as M

REPO = pathlib.Path(__file__).resolve().parents[2]
OUT = REPO / "tests" / "vectors" / "io"
MTU = 1420

A4 = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
B4 = bytes([192, 168, 7, 9]), bytes([172, 16, 0, 33])
A6 = bytes.fromhex("fd00" + "00" * 12 + "0001"), bytes.fromhex("fd00" + "00" * 12 + "0002")


def payload(n: int, salt: int = 0) -> bytes:
    return bytes((i * 7 + salt * 13 + (i >> 8)) & 0xFF for i in range(n))


def ipv4(l4: bytes, proto: int, addrs=A4, ident=0x1234, tos=0, ttl=64, df=True,
         options: bytes = b"", frag: int = 0) -> bytes:
    ihl = 20 + len(options)
    flags = (0x4000 if df else 0) | frag
    h = bytearray(struct.pack("!BBHHHBBH4s4s", 0x40 | ihl // 4, tos, ihl + len(l4), ident,
                              flags, ttl, proto, 0, addrs[0], addrs[1]) + options)
    M.ipv4_header_checksum(h, ihl)
    return bytes(h) + l4


def ipv6(l4: bytes, proto: int, addrs=A6, tclass=0, flow=0x12345, hop=64) -> bytes:
    first = (6 << 28) | (tclass << 20) | flow
    return struct.pack("!IHBB16s16s", first, len(l4), proto, hop, addrs[0], addrs[1]) + l4


def tcp(data: bytes, seq: int, flags=M.ACK, ack=0x01020304, ports=(40000, 443),
        options: bytes = b"") -> bytes:
    doff = (20 + len(options)) // 4
    return struct.pack("!HHIIBBHHH", ports[0], ports[1], seq & 0xFFFFFFFF, ack, doff << 4,
                       flags, 0xFFFF, 0, 0) + options + data


def udp(data: bytes, ports=(5000, 6000)) -> bytes:
    return struct.pack("!HHHH", ports[0], ports[1], 8 + len(data), 0) + data


def with_partial(p: bytes, csum_at: int) -> bytes:
    """As the kernel hands a packet over with NEEDS_CSUM: the checksum
    field holds the folded pseudo-header sum."""
    h = M.parse_inner(p)
    b = bytearray(p)
    M.put16(b, h.ihl + csum_at, M.fold(M.pseudo_sum(p, h.v6, h.l4, h.total - h.ihl)))
    return bytes(b)


def finish(p: bytes) -> bytes:
    """A packet with a correct transport checksum (what a peer sends)."""
    h = M.parse_inner(p)
    at = h.ihl + (16 if h.l4 == M.TCP else 6)
    b = bytearray(p)
    M.put16(b, at, 0)
    M.put16(b, at, M.checksum(bytes(b[h.ihl:h.total]),
                              M.pseudo_sum(p, h.v6, h.l4, h.total - h.ihl)))
    return bytes(b)


TS_OPT = bytes([1, 1, 8, 10]) + struct.pack("!II", 1000, 2000)


def gso(p: bytes, gso_type: int, size: int) -> tuple[bytes, bytes]:
    h = M.parse_inner(p)
    off = 16 if h.l4 == M.TCP else 6
    return M.Vnet(M.NEEDS_CSUM, gso_type, h.hdrs, size, h.ihl, off).pack(), with_partial(p, off)


def udp_zero_csum_case() -> tuple[bytes, bytes]:
    """A UDP super-packet whose second segment's checksum comes out 0 and
    must be written 0xffff: that segment's last payload word is set to the
    complement of the sum of everything else in it."""
    size, data = 600, bytearray(payload(1200, 5))
    data[-2:] = b"\0\0"
    second = bytearray(M.segment(*gso(ipv4(udp(bytes(data)), M.UDP), M.GSO_UDP_L4, size))[1])
    M.put16(second, 20 + 6, 0)
    s = M.fold(M.ones_sum(bytes(second[20:]),
                          M.pseudo_sum(bytes(second), False, M.UDP, len(second) - 20)))
    data[-2:] = struct.pack("!H", ~s & 0xFFFF)
    return gso(ipv4(udp(bytes(data)), M.UDP), M.GSO_UDP_L4, size)


def segment_cases() -> list[dict]:
    cases = []

    def add(name: str, vh: bytes, p: bytes) -> None:
        r = M.segment(vh, p)
        case = {"name": name, "vnet": vh.hex(), "packet": p.hex(), "mtu": MTU,
                "error": r if isinstance(r, str) else "",
                "segments": [] if isinstance(r, str) else
                [{"inner": s.hex(), "padded_len": M.padded_length(len(s), MTU)} for s in r]}
        cases.append(case)

    add("tcp4_four_segments_fin_psh_cwr",
        *gso(ipv4(tcp(payload(4000), 1000, M.ACK | M.PSH | M.FIN | M.CWR), M.TCP), M.GSO_TCPV4, 1200))
    add("tcp4_id_and_seq_wrap",
        *gso(ipv4(tcp(payload(3000, 1), 0xFFFFFC00), M.TCP, ident=0xFFFF), M.GSO_TCPV4, 1000))
    add("tcp4_ip_options",
        *gso(ipv4(tcp(payload(2500, 2), 7), M.TCP, options=bytes([1, 1, 1, 0])), M.GSO_TCPV4, 1300))
    add("tcp6_timestamps",
        *gso(ipv6(tcp(payload(5000, 3), 99, M.ACK | M.PSH, options=TS_OPT), M.TCP), M.GSO_TCPV6, 1348))
    add("tcp4_one_segment", *gso(ipv4(tcp(payload(700, 4), 5), M.TCP), M.GSO_TCPV4, 1380))
    add("tcp4_small_mss_odd_tail",
        *gso(ipv4(tcp(payload(1537, 6), 12), M.TCP, tos=0x02), M.GSO_TCPV4, 536))
    add("udp4_three_segments", *gso(ipv4(udp(payload(3100, 7)), M.UDP), M.GSO_UDP_L4, 1400))
    add("udp6_two_segments", *gso(ipv6(udp(payload(2001, 8)), M.UDP), M.GSO_UDP_L4, 1232))
    add("udp4_zero_checksum_written_ffff", *udp_zero_csum_case())
    add("none_plain_icmp", M.Vnet().pack(), ipv4(bytes([8, 0, 0, 0]) + payload(56, 9), 1))
    add("none_data_valid", M.Vnet(M.DATA_VALID).pack(), finish(ipv4(tcp(payload(100), 1), M.TCP)))
    p = with_partial(ipv4(tcp(payload(333, 10), 77, M.ACK | M.PSH), M.TCP), 16)
    add("none_needs_csum_tcp4", M.Vnet(M.NEEDS_CSUM, 0, 0, 0, 20, 16).pack(), p)
    p = with_partial(ipv6(udp(payload(91, 11)), M.UDP), 6)
    add("none_needs_csum_udp6", M.Vnet(M.NEEDS_CSUM, 0, 0, 0, 40, 6).pack(), p)
    p = ipv4(tcp(payload(3000), 1), M.TCP)
    add("err_vnet_flags", M.Vnet(3).pack(), p)
    add("err_vnet_ecn", M.Vnet(M.NEEDS_CSUM, 0x81, 40, 1000, 20, 16).pack(), p)
    add("err_vnet_csum_outside", M.Vnet(M.NEEDS_CSUM, 0, 0, 0, 3043, 16).pack(), p)
    add("err_gso_family", gso(p, M.GSO_TCPV6, 1000)[0], p)
    add("err_gso_csum_start", M.Vnet(M.NEEDS_CSUM, M.GSO_TCPV4, 40, 1000, 21, 16).pack(), p)
    add("err_gso_udp_on_tcp", M.Vnet(M.NEEDS_CSUM, M.GSO_UDP_L4, 28, 1000, 20, 6).pack(), p)
    add("err_gso_fragment",
        M.Vnet(M.NEEDS_CSUM, M.GSO_TCPV4, 40, 1000, 20, 16).pack(),
        ipv4(tcp(payload(3000), 1), M.TCP, frag=0x2000))
    add("err_gso_no_payload", *gso(ipv4(tcp(b"", 1), M.TCP), M.GSO_TCPV4, 1000))
    return cases


def flow4(n: int, size: int, seq0=1, ports=(40000, 443), addrs=A4, last_flags=M.ACK | M.PSH,
          salt=0, **kw) -> list[bytes]:
    out = []
    for i in range(n):
        fl = last_flags if i == n - 1 else M.ACK
        out.append(finish(ipv4(tcp(payload(size, salt + i), seq0 + i * size, fl, ports=ports),
                               M.TCP, addrs=addrs, ident=100 + i, **kw)))
    return out


def coalesce_cases() -> list[dict]:
    cases = []

    def add(name: str, packets: list[bytes], **cfg) -> None:
        c = M.Config(**cfg)
        w = M.coalesce(packets, c)
        cases.append({"name": name, "udp": c.udp, "single_flags": c.single_flags,
                      "max_bytes": c.max_bytes, "max_segments": c.max_segments,
                      "inputs": [p.hex() for p in packets],
                      "writes": [{"vnet": v.hex(), "packet": p.hex()} for v, p in w]})

    add("tcp4_bulk_ends_psh", flow4(5, 1000))
    short = flow4(3, 1000, last_flags=M.ACK)
    short[1] = finish(ipv4(tcp(payload(400, 1), 1001), M.TCP, ident=101))
    short[2] = finish(ipv4(tcp(payload(1000, 2), 1401), M.TCP, ident=102))
    add("tcp4_short_closes", short)
    gap = flow4(4, 900, last_flags=M.ACK)
    gap[2] = finish(ipv4(tcp(payload(900, 2), 1 + 3 * 900), M.TCP, ident=102))
    add("tcp4_sequence_gap", gap)
    acks = flow4(4, 800, last_flags=M.ACK)
    acks[2] = finish(ipv4(tcp(payload(800, 2), 1 + 2 * 800, ack=0x01020305), M.TCP, ident=102))
    add("tcp4_new_ack", acks)
    a, b = flow4(4, 1000, last_flags=M.ACK), flow4(3, 700, ports=(40001, 443), salt=50)
    syn_a = finish(ipv4(tcp(b"", 4001, M.ACK | M.FIN), M.TCP))
    icmp = ipv4(bytes([8, 0, 0, 0]) + payload(20), 1)
    add("interleaved_flows_fin_icmp", [a[0], b[0], a[1], icmp, b[1], a[2], b[2], a[3], syn_a])
    ttl = flow4(3, 1000, last_flags=M.ACK)
    ttl[2] = finish(ipv4(tcp(payload(1000, 2), 2001), M.TCP, ident=102, ttl=63))
    add("tcp4_ttl_differs", ttl)
    df = flow4(3, 1000, last_flags=M.ACK)
    df[1] = finish(ipv4(tcp(payload(1000, 1), 1001), M.TCP, ident=101, df=False))
    add("tcp4_df_differs", df)
    ecn = flow4(3, 1000, last_flags=M.ACK, tos=0x02)
    ecn[2] = finish(ipv4(tcp(payload(1000, 2), 2001), M.TCP, ident=102, tos=0x03))
    add("tcp4_ecn_differs", ecn)
    six = [finish(ipv6(tcp(payload(1200, i), 5 + i * 1200, options=TS_OPT), M.TCP,
                       flow=0x100 + i)) for i in range(4)]
    six[3] = finish(ipv6(tcp(payload(1200, 3), 5 + 3 * 1200,
                             options=TS_OPT[:-1] + b"\x01"), M.TCP))
    add("tcp6_options_differ_flow_label_may", six)
    up = [finish(ipv4(udp(payload(1300, i)), M.UDP, ident=i)) for i in range(4)]
    up.append(finish(ipv4(udp(payload(200, 9)), M.UDP)))
    add("udp4_merged", up, udp=True)
    add("udp4_not_enabled", up[:3])
    add("udp6_merged", [finish(ipv6(udp(payload(1000, i)), M.UDP)) for i in range(3)], udp=True)
    add("tcp4_segment_limit", flow4(9, 500, last_flags=M.ACK), max_segments=4)
    add("tcp4_byte_limit", flow4(6, 1400, last_flags=M.ACK), max_bytes=4300)
    flows = [flow4(2, 300, ports=(30000 + i, 443), last_flags=M.ACK, salt=i) for i in range(33)]
    first, second = [f[0] for f in flows], [f[1] for f in flows]
    # 32 entries, 31 of them merged; the 33rd flow writes flow 0 (oldest,
    # alone), and flow 0's return writes flow 1 (merged).
    add("table_full_writes_oldest", first[:32] + second[1:32] + [first[32], second[0], second[32]])
    add("single_flags_data_valid", [icmp] + flow4(2, 600), single_flags=M.DATA_VALID)
    opts = flow4(2, 600, options=bytes([1, 1, 1, 0]))
    add("ipv4_options_alone", opts)
    return cases


DESCRIPTION = {
    "segment": "Feature 4 section 3.2: TUN super-packets and the inner packets they become.",
    "coalesce": "Feature 4 section 6: inner packets offered in order, then flushed; the TUN writes.",
}


def cpp_string(s: str) -> str:
    return json.dumps(s)


def render(name: str, doc: dict) -> str:
    ns = f"io_{name}"
    lines = [f"// Generated by tools/io-model/gen_io_vectors.py from {name}.json. Do not edit:",
             "// change the generator and regenerate (docs/ENGINEERING.md, Testing).",
             "#pragma once", "", "#include <array>", "#include <cstddef>",
             "#include <string_view>", "",
             "// NOLINTBEGIN(readability-identifier-naming): names mirror the JSON keys.",
             f"namespace styx::vectors::{ns} {{", "",
             f"inline constexpr std::string_view description = {cpp_string(doc['description'])};"]
    cases = doc["cases"]
    if name == "segment":
        outs = [(i, s) for i, c in enumerate(cases) for s in c["segments"]]
        lines += ["struct Case {", "    std::string_view name;", "    std::string_view vnet;",
                  "    std::string_view packet;", "    std::size_t mtu;",
                  "    std::string_view error;", "    std::size_t first;",
                  "    std::size_t count;", "};", "struct Out {", "    std::string_view inner;",
                  "    std::size_t padded_len;", "};"]
        rows, first = [], 0
        for c in cases:
            n = len(c["segments"])
            rows.append(f"    {{{cpp_string(c['name'])}, \"{c['vnet']}\", \"{c['packet']}\", "
                        f"{c['mtu']}, {cpp_string(c['error'])}, {first}, {n}}},")
            first += n
        lines += [f"inline constexpr std::array<Case, {len(cases)}> cases = {{{{", *rows, "}};"]
        lines += [f"inline constexpr std::array<Out, {len(outs)}> outputs = {{{{",
                  *[f"    {{\"{s['inner']}\", {s['padded_len']}}}," for _, s in outs], "}};"]
    else:
        lines += ["struct Case {", "    std::string_view name;", "    bool udp;",
                  "    unsigned single_flags;", "    std::size_t max_bytes;",
                  "    std::size_t max_segments;", "    std::size_t first_input;",
                  "    std::size_t inputs;", "    std::size_t first_write;",
                  "    std::size_t writes;", "};", "struct Write {",
                  "    std::string_view vnet;", "    std::string_view packet;", "};"]
        rows, fi, fw = [], 0, 0
        for c in cases:
            ni, nw = len(c["inputs"]), len(c["writes"])
            rows.append(f"    {{{cpp_string(c['name'])}, {str(c['udp']).lower()}, "
                        f"{c['single_flags']}, {c['max_bytes']}, {c['max_segments']}, "
                        f"{fi}, {ni}, {fw}, {nw}}},")
            fi, fw = fi + ni, fw + nw
        ins = [p for c in cases for p in c["inputs"]]
        ws = [w for c in cases for w in c["writes"]]
        lines += [f"inline constexpr std::array<Case, {len(cases)}> cases = {{{{", *rows, "}};"]
        lines += [f"inline constexpr std::array<std::string_view, {len(ins)}> inputs = {{{{",
                  *[f"    \"{p}\"," for p in ins], "}};"]
        lines += [f"inline constexpr std::array<Write, {len(ws)}> writes = {{{{",
                  *[f"    {{\"{w['vnet']}\", \"{w['packet']}\"}}," for w in ws], "}};"]
    lines += ["", f"}} // namespace styx::vectors::{ns}", "// NOLINTEND(readability-identifier-naming)", ""]
    return "\n".join(lines)


def fuzz_seeds(segs: list[dict], coals: list[dict]) -> dict[str, bytes]:
    """Seed inputs for fuzz/io_fuzz.cpp in its input formats: the segmenter's
    is an MTU knob byte, the vnet header, the packet; the coalescer's two
    knob bytes (UDP on, 64 segments), then length-prefixed packets; the
    validators' are bare packets and transport segments."""
    out = {}
    for c in segs:
        out[f"fuzz_seeds/segment/{c['name']}.bin"] = (
            b"\x12" + bytes.fromhex(c["vnet"]) + bytes.fromhex(c["packet"]))
    for c in coals:
        b = bytearray([0xFD, 0xFF])
        for p in c["inputs"]:
            raw = bytes.fromhex(p)
            b += struct.pack("!H", len(raw)) + raw
        out[f"fuzz_seeds/coalesce/{c['name']}.bin"] = bytes(b)
        # The validators' seeds: each case's first packet, and its
        # transport segment.
        first = bytes.fromhex(c["inputs"][0])
        h = M.parse_inner(first)
        out[f"fuzz_seeds/inner/{c['name']}.bin"] = first
        if h.l4:
            out[f"fuzz_seeds/l4/{c['name']}.bin"] = first[h.ihl:h.total]
    return out


def render_all() -> dict[str, str | bytes]:
    out: dict[str, str | bytes] = {}
    cases = {"segment": segment_cases(), "coalesce": coalesce_cases()}
    for name, cs in cases.items():
        doc = {"description": DESCRIPTION[name],
               "generator": "tools/io-model/gen_io_vectors.py (iomodel.py)",
               "encoding": "Byte strings are lowercase hex; vnet headers little-endian as on the TUN.",
               "cases": cs}
        out[f"{name}.json"] = json.dumps(doc, indent=1) + "\n"
        out[f"generated/io_{name}.hpp"] = render(name, doc)
    out.update(fuzz_seeds(cases["segment"], cases["coalesce"]))
    return out


def read(path: pathlib.Path, like: str | bytes) -> str | bytes | None:
    if not path.exists():
        return None
    return path.read_bytes() if isinstance(like, bytes) else path.read_text()


def main() -> int:
    check = "--check" in sys.argv[1:]
    stale = []
    for rel, content in render_all().items():
        path = OUT / rel
        if check:
            if read(path, content) != content:
                stale.append(rel)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content)
    for rel in stale:
        print(f"stale: tests/vectors/io/{rel} (run tools/io-model/gen_io_vectors.py)")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
