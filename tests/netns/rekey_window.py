#!/usr/bin/env python3
"""Is the loss around a rekey worse than the loss anywhere else in the stream?

Test-only (feature 1 M5, §10.4; decision 0017). tests/netns/run.sh calls it
after the rekey scenario's main stream, once per run, with both directions.

The paced sender (styx_netns_stream send) schedules sequence number n at
start + n / rate on CLOCK_MONOTONIC, the clock of styx_netns_peer's "t="
events, so an event time maps to a sequence number in each direction. A
packet's real send time is at most max_late_ms after its schedule.

For each direction:
  - the rekey window is every sequence number whose send time can fall in
    [window_start, window_end]: from (window_start - late - start) * rate to
    (window_end - start) * rate;
  - the background is every other sequence number; it is cut into sliding
    windows of the rekey window's length (step a quarter of it) that do not
    overlap the rekey window;
  - the direction FAILS if the rekey window lost a packet and lost more than
    every background window did. With no background window (a stream too
    short to have one) any loss in the rekey window fails;
  - it also FAILS unless the tunnel still delivers after the rekey: at least
    one second of stream must follow the window, and no second's worth of
    consecutive packets after it may all be missing. Without this, a rekey that broke
    the tunnel for good would pass, its loss hidden in a background made of
    the dead stream after it. This is liveness, not a loss limit: an
    outage of a whole second is never background.

Why the most-lossy background window and not a rate threshold: loss on a
loaded runner comes in bursts (CPU stalls), so a per-packet binomial model of
the background would call ordinary bursts significant. Comparing with
background windows of the same length uses the stream's own burst
distribution. If the rekey window were just another window, it would be the
strictly worst of the N + 1 by chance at most 1 / (N + 1) of the time; the
overlapping windows make the maximum larger still, so less than that. When
the background is clean (the expected case at half the calibrated rate) the
test is as strict as before: any loss around the rekey fails.

Usage:
  rekey_window.py --rate PPS --late-ms L --window T0 T1
                  [--event NAME T]...
                  --dir NAME START SENT MAX GAPS_FILE [--dir ...]
GAPS_FILE holds "FIRST LENGTH" lines (styx_netns_stream recv --gaps).
Sequence numbers from MAX to SENT - 1 never arrived and count as missing.
Exit 0: no direction failed; 1: one did; 2: bad input.
"""

from __future__ import annotations

import argparse
import itertools
import math
import sys


def load_missing(path: str, sent: int, max_seen: int) -> bytearray:
    missing = bytearray(sent)
    with open(path, encoding="ascii") as f:
        for line in f:
            if not line.strip():
                continue
            first, length = (int(x) for x in line.split())
            if first < 0 or length <= 0 or first + length > sent:
                raise ValueError(f"{path}: gap {first}+{length} outside 0..{sent}")
            missing[first : first + length] = b"\x01" * length
    for n in range(min(max_seen, sent), sent):
        missing[n] = 1
    return missing


def seq_at(t: float, start: float, rate: int) -> int:
    return math.floor((t - start) * rate)


def analyse(name, start, sent, max_seen, gaps, args, out) -> bool:
    rate = args.rate
    late = args.late_ms / 1000.0
    missing = load_missing(gaps, sent, max_seen)
    prefix = [0, *itertools.accumulate(missing)]
    total_lost = prefix[sent]

    def lost(lo: int, hi: int) -> int:
        return prefix[hi] - prefix[lo]

    lo = max(0, seq_at(args.window[0] - late, start, rate))
    hi = min(sent, max(lo, seq_at(args.window[1], start, rate) + 1))
    width = hi - lo
    for ev_name, t in args.event:
        out(f"{name} event {ev_name} t={t:.6f} seq={seq_at(t, start, rate)}")
    in_window = lost(lo, hi) if width > 0 else 0
    outside = sent - width
    bg_lost = total_lost - in_window
    bg_rate = bg_lost / outside if outside > 0 else 0.0

    tiles = []
    if width > 0:
        step = max(1, width // 4)
        for s in itertools.chain(range(0, lo - width + 1, step),
                                 range(hi, sent - width + 1, step)):
            tiles.append(lost(s, s + width))
    worst = max(tiles, default=None)

    # Liveness after the rekey: each whole second after the window delivers.
    after = sent - hi
    dead_at = missing.find(b"\x01" * rate, hi)  # a second's worth of packets in a row
    if after < rate:
        out(f"{name} FAIL: the stream ended {after / rate:.2f} s after the rekey window;"
            " nothing shows the new keypair carrying data")
        return False
    if dead_at != -1:
        out(f"{name} FAIL: the tunnel delivered nothing for a whole second after the"
            f" rekey, from seq {dead_at}")
        return False

    out(f"{name} window seq [{lo}, {hi}) = {width} packets: lost {in_window}"
        f" ({in_window / width if width else 0:.4%})")
    out(f"{name} background: lost {bg_lost} of {outside} ({bg_rate:.4%}),"
        f" expected in a window this long {bg_rate * width:.1f};"
        f" {len(tiles)} background windows, the worst lost {worst}")
    if in_window == 0:
        return True
    if worst is None:
        out(f"{name} FAIL: loss around the rekey and no background to compare with")
        return False
    if in_window > worst:
        out(f"{name} FAIL: the rekey window lost more ({in_window}) than any"
            f" background window of the same length ({worst})")
        return False
    out(f"{name} ok: the rekey window's loss is within the background's")
    return True


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--rate", type=int, required=True)
    p.add_argument("--late-ms", type=float, required=True)
    p.add_argument("--window", type=float, nargs=2, required=True, metavar=("T0", "T1"))
    p.add_argument("--event", nargs=2, action="append", default=[], metavar=("NAME", "T"))
    p.add_argument("--dir", nargs=5, action="append", required=True,
                   metavar=("NAME", "START", "SENT", "MAX", "GAPS"))
    args = p.parse_args()
    args.event = [(n, float(t)) for n, t in args.event]
    if args.rate <= 0 or args.window[1] < args.window[0] or args.late_ms < 0:
        print("rekey_window.py: bad --rate, --late-ms or --window", file=sys.stderr)
        return 2
    ok = True
    try:
        for name, start, sent, max_seen, gaps in args.dir:
            ok &= analyse(name, float(start), int(sent), int(max_seen), gaps, args, print)
    except (OSError, ValueError) as e:
        print(f"rekey_window.py: {e}", file=sys.stderr)
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
