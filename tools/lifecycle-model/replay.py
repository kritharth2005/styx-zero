#!/usr/bin/env python3
"""Differential test: replay C++ lifecycle traces through the reference model.

Usage: replay.py TRACE_FILE

The C++ dumper (tests/lifecycle/trace_dump.cpp) writes, per trace:

    peer <persistent_keepalive_s> <probe_after_s>
    in <kind> <intent> <cause> <reason> <wake> <epoch> <now> <endpoint>
       <key_usable> <key_created> <key_we_initiated> <rx_any> <rx_data>
       <tx_data> <tx_first_since_rx> <e0> ... <e15>
    out <deadline> <action> ...

(each record on one line). Times are integers in nanoseconds or "never".
The model keeps its own state for each trace; only the inputs, the
observed snapshot and the entropy come from the file. The model's actions
and deadline must equal the "out" record. Exit status 0 if every step
matches, 1 at the first difference (printed with its context).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import model  # noqa: E402  (the path is set just above)


def time(v: str):
    return None if v == "never" else int(v)


def show(t):
    return "never" if t is None else str(t)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    traces = steps = 0
    state = None
    pending = None  # (line number, input record)
    history: list[str] = []
    with open(argv[1], encoding="ascii") as f:
        for n, line in enumerate(f, 1):
            w = line.split()
            if not w:
                continue
            if w[0] == "peer":
                traces += 1
                state = model.State(persistent_keepalive_s=int(w[1]), probe_after_s=int(w[2]))
                history = []
                continue
            if w[0] == "in":
                pending = (n, w)
                continue
            if w[0] != "out" or pending is None or state is None:
                print(f"line {n}: malformed trace", file=sys.stderr)
                return 1
            _, i = pending
            inp = model.Input(kind=i[1], intent=i[2], cause=i[3], reason=i[4],
                              wake=int(i[5]), epoch=int(i[6]))
            now = int(i[7])
            obs = model.Observed(
                endpoint=i[8] == "1",
                key=model.Keys(usable=i[9] == "1", created=time(i[10]), we_initiated=i[11] == "1"),
                rx_any=time(i[12]), rx_data=time(i[13]), tx_data=time(i[14]),
                tx_first_since_rx=time(i[15]))
            entropy = [int(v) for v in i[16:32]]
            before = repr(state)
            actions, deadline = model.step(state, inp, now, obs, entropy)
            steps += 1
            want_deadline, want_actions = time(w[1]), w[2:]
            history.append(" ".join(i[1:16]))
            if actions != want_actions or deadline != want_deadline:
                print(f"DIFFERENCE at line {n} (trace {traces}, step {len(history)})")
                print("  last inputs:")
                for h in history[-8:]:
                    print("    " + h)
                print(f"  model state before: {before}")
                print(f"  C++:   deadline {show(want_deadline)} actions {want_actions}")
                print(f"  model: deadline {show(deadline)} actions {actions}")
                return 1
            pending = None
    print(f"{traces} traces, {steps} steps: the model and the C++ agree")
    return 0 if steps > 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
