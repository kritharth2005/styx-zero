#!/usr/bin/env python3
"""Feature 5 §14: median and interquartile range of compare.sh's flow lines."""
import collections
import re
import statistics
import sys

flows = collections.defaultdict(lambda: {"gbps": [], "cpb": []})
rtts = []
for line in open(sys.argv[1]):
    m = re.match(r"(\S+) (max|paced)-run\d+ dir=(\w+) rate=(\S+) gbps=(\S+) cycles_per_byte=(\S+)", line)
    if m:
        impl, kind, d, rate, gbps, cpb = m.groups()
        key = (impl, d, "max" if kind == "max" else f"{rate}G")
        flows[key]["gbps"].append(float(gbps))
        flows[key]["cpb"].append(float(cpb))
    elif " rtt-" in line:
        rtts.append(line.strip())


def med_iqr(v):
    if len(v) < 2:
        return f"{v[0]:.2f}" if v else "-"
    q = statistics.quantiles(v, n=4)
    return f"{statistics.median(v):.2f} [{q[0]:.2f}-{q[2]:.2f}]"


print(f"{'impl':10} {'dir':3} {'rate':5} {'Gbit/s med [IQR]':24} cycles/byte med [IQR]")
for (impl, d, rate), r in sorted(flows.items()):
    print(f"{impl:10} {d:3} {rate:5} {med_iqr(r['gbps']):24} {med_iqr(r['cpb'])}")
for line in rtts:
    print(line)
