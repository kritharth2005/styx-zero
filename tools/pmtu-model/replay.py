#!/usr/bin/env python3
"""Differential test: replay C++ path MTU traces through the reference model.

Usage: replay.py TRACE_FILE

tests/pmtu/trace_dump.cpp writes, per trace, "peer" and then for each step

    in <kind> <auto> <high> <low> <size> <token> <fresh> <now> <session> <tx_data>
    out <deadline> <action> ...

Times are nanoseconds or "never". Exit 0 if every step matches.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import model  # noqa: E402


def time(v: str):
    return None if v == "never" else int(v)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    traces = steps = 0
    state = pending = None
    with open(argv[1], encoding="ascii") as f:
        for n, line in enumerate(f, 1):
            w = line.split()
            if not w:
                continue
            if w[0] == "peer":
                traces += 1
                state = model.State()
                continue
            if w[0] == "in":
                pending = w
                continue
            if w[0] != "out" or pending is None or state is None:
                print(f"line {n}: malformed trace", file=sys.stderr)
                return 1
            i = pending
            before = repr(state)
            acts, deadline = model.step(
                state, model.KINDS[int(i[1])], i[2] == "1", int(i[3]), int(i[4]), int(i[5]),
                int(i[6]), int(i[7]), int(i[8]), i[9] == "1", time(i[10]))
            steps += 1
            if acts != w[2:] or deadline != time(w[1]):
                print(f"DIFFERENCE at line {n} (trace {traces})")
                print(f"  input: {' '.join(i[1:])}")
                print(f"  model state before: {before}")
                print(f"  C++:   deadline {w[1]} actions {w[2:]}")
                print(f"  model: deadline {deadline} actions {acts}")
                return 1
            pending = None
    print(f"{traces} traces, {steps} steps: the model and the C++ agree")
    return 0 if steps > 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
