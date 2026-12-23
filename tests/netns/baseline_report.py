#!/usr/bin/env python3
"""Summaries for run.sh's M5 baseline scenario (feature 2 §12 M5, §14;
decision 0026). Test tooling, run by hand.

  baseline_report.py rtt FILE          ping output -> "n N p50_us X p99_us Y"
  baseline_report.py iperf FILE        iperf3 -J output -> "X Gbit/s ..."
  baseline_report.py profile --period P --packets N --wakeups W < perf-script
      perf script -F comm,ip,sym,dso of `perf record -e cycles:u -c P` on
      the engine -> worker user-mode cycles per packet, by owner. Every
      sample stands for P user-mode cycles, so system calls (kernel mode)
      are excluded, as §14's per-packet figure is. The "feature 2 total"
      line is §14's budget: engine, rt, os, liburcu and vdso (owner's
      reading, 2026-12-05; decision 0026). "CF-4 total" adds Feature 4's
      per-packet io, without per-byte copy and checksum (Feature 4 A7).
  baseline_report.py netdiff [--match RE] BEFORE AFTER
      Two snapshots of /proc/net/snmp and /proc/net/netstat (concatenated)
      -> the counters that changed (and whose name matches RE), one line.
  baseline_report.py softnet BEFORE AFTER
      Two snapshots of /proc/net/softnet_stat -> packets the backlog
      dropped and time squeezes, summed over CPUs.
  baseline_report.py retrans FILE
      iperf3 -J --get-server-output of a -R run -> the sender's (server's)
      retransmissions per second, nonzero seconds only.
"""

import argparse
import collections
import json
import re
import sys

# Owner of a symbol, first match wins.
CATEGORIES = [
    ("feature 1: AEAD (HACL*)", re.compile(r"^(Hacl_|EverCrypt_|Lib_|FStar_|chacha|poly1305|double_round)")),
    ("feature 1: session, proto", re.compile(r"styx::(session|crypto|proto)::")),
    ("feature 1: validators (EverParse)", re.compile(r"^Wire")),
    ("liburcu", re.compile(r"^urcu_|rcu_")),
    ("feature 2: engine, rt, os", re.compile(r"styx::(engine|rt|os|core)::")),
    # Feature 4 A7: per-byte copy and checksum have their own target (§15).
    ("feature 4: copy and checksum", re.compile(r"styx::io::.*(csum|partial|copy)")),
    ("feature 4: io", re.compile(r"styx::io::")),
]


def category(dso, sym):
    if "libc.so" in dso or sym.endswith("@plt"):
        return "libc (memcpy, syscall wrappers)"
    if "vdso" in dso:
        return "vdso (clock_gettime)"
    for name, rx in CATEGORIES:
        if rx.search(sym):
            return name
    return f"other ({dso.rsplit('/', 1)[-1]})"


# What §14's per-packet budget counts.
FEATURE2 = {"feature 2: engine, rt, os", "liburcu", "vdso (clock_gettime)"}
# What Feature 4's CF-4 counts (A7): the above plus Feature 4's per-packet io.
CF4 = FEATURE2 | {"feature 4: io"}


def counters(path):
    """/proc/net/snmp and /proc/net/netstat: header line, value line."""
    out = {}
    lines = open(path).read().splitlines()
    for head, vals in zip(lines, lines[1:]):
        h, v = head.split(), vals.split()
        if not h or h[0] != v[0] or not v[1:] or not v[1].lstrip("-").isdigit():
            continue
        for k, x in zip(h[1:], v[1:]):
            out[h[0].rstrip(":") + k] = int(x)
    return out


def netdiff(before, after, match=None):
    a, b = counters(before), counters(after)
    rx = re.compile(match) if match else None
    d = [(k, b[k] - a.get(k, 0)) for k in b
         if b[k] != a.get(k, 0) and (rx is None or rx.search(k))]
    return " ".join(f"{k} {v:+d}" for k, v in sorted(d)) or "no change"


def softnet(before, after):
    def cols(path):
        rows = [[int(x, 16) for x in line.split()] for line in open(path) if line.strip()]
        return sum(r[1] for r in rows), sum(r[2] for r in rows)
    (d0, s0), (d1, s1) = cols(before), cols(after)
    return f"dropped +{d1 - d0} time_squeeze +{s1 - s0}"


def retrans(path):
    try:
        text = open(path).read()
        d = json.loads(text[text.index("{"):])
        srv = d["server_output_json"]
    except (OSError, ValueError, KeyError) as e:
        return f"unreadable ({e})"
    out = []
    for iv in srv.get("intervals", []):
        s = iv["sum"]
        if s.get("retransmits"):
            out.append(f"{s['start']:.0f}s:{s['retransmits']}")
    total = srv.get("end", {}).get("sum_sent", {}).get("retransmits", "?")
    return f"total {total} " + (" ".join(out) if out else "none")


def rtt(path):
    text = open(path).read()
    v = sorted(float(x) * 1000 for x in re.findall(r"time=([0-9.]+) ms", text))
    if not v:
        return "no replies"
    return f"n {len(v)} p50_us {v[len(v) // 2]:.0f} p99_us {v[min(len(v) - 1, int(len(v) * 0.99))]:.0f}"


def iperf(path):
    try:
        text = open(path).read()
        d = json.loads(text[text.index("{"):])  # iperf3 may warn first
    except (OSError, ValueError) as e:
        return f"unreadable ({e})"
    if "error" in d:
        return f"error {d['error']}"
    end = d["end"]
    rx = end.get("sum_received") or end["sum"]  # what the receiver got
    out = f"{rx['bits_per_second'] / 1e9:.2f} Gbit/s received"
    if d["start"]["test_start"]["protocol"] == "UDP":
        s = end["sum"]
        out += f", lost {s.get('lost_percent', 0):.2f}% of {s.get('packets', 0)}"
    else:
        out += f", retransmits {end['sum_sent'].get('retransmits', 0)}"
    cpu = end.get("cpu_utilization_percent", {})
    if cpu:
        out += f" cpu host {cpu['host_total']:.0f}% remote {cpu['remote_total']:.0f}%"
    return out


def profile(a):
    by_cat = collections.Counter()
    by_sym = collections.Counter()
    total = 0
    for line in sys.stdin:
        # "styx-w0  555a4c0fa5e6 sym+off (dso)"
        m = re.match(r"\s*(\S+)\s+[0-9a-f]+\s+(.*?)\s+\(([^()]*)\)\s*$", line)
        if not m or not m.group(1).startswith("styx-w"):
            continue
        sym = re.sub(r"\+0x[0-9a-f]+$", "", m.group(2).strip())
        by_cat[category(m.group(3), sym)] += 1
        by_sym[sym] += 1
        total += 1
    if total == 0 or a.packets == 0 or a.wakeups == 0:
        return "no worker samples or no packets"
    per = a.period / a.packets
    out = [f"packets {a.packets} wakeups {a.wakeups} packets/wakeup {a.packets / a.wakeups:.1f}"
           f" worker user cycles/packet {total * per:.0f} ({total} samples)"]
    f2 = sum(n for name, n in by_cat.items() if name in FEATURE2)
    out.append(f"  feature 2 total (§14 budget 50)    {f2 * per:7.1f} cycles/packet")
    cf4 = sum(n for name, n in by_cat.items() if name in CF4)
    out.append(f"  CF-4 total (F4 §15 target 50)      {cf4 * per:7.1f} cycles/packet")
    for name, n in by_cat.most_common():
        out.append(f"  {name:34s} {n * per:7.1f} cycles/packet {100 * n / total:5.1f}%")
    out.append("  top symbols, cycles/packet:")
    for sym, n in by_sym.most_common(a.top):
        out.append(f"    {n * per:7.1f}  {sym[:110]}")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("rtt").add_argument("file")
    sub.add_parser("iperf").add_argument("file")
    nd = sub.add_parser("netdiff")
    nd.add_argument("--match")
    nd.add_argument("before")
    nd.add_argument("after")
    sn = sub.add_parser("softnet")
    sn.add_argument("before")
    sn.add_argument("after")
    sub.add_parser("retrans").add_argument("file")
    p = sub.add_parser("profile")
    p.add_argument("--period", type=int, required=True)
    p.add_argument("--packets", type=int, required=True)
    p.add_argument("--wakeups", type=int, required=True)
    p.add_argument("--top", type=int, default=15)
    a = ap.parse_args()
    if a.cmd == "rtt":
        print(rtt(a.file))
    elif a.cmd == "iperf":
        print(iperf(a.file))
    elif a.cmd == "netdiff":
        print(netdiff(a.before, a.after, a.match))
    elif a.cmd == "softnet":
        print(softnet(a.before, a.after))
    elif a.cmd == "retrans":
        print(retrans(a.file))
    else:
        print(profile(a))
    return 0


if __name__ == "__main__":
    sys.exit(main())
