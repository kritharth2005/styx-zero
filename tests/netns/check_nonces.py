#!/usr/bin/env python3
"""Feature 5 §11.2: no (keypair, counter) pair sealed twice.

Reads the testhooks engine's --test-nonce-log file: 16-byte records of
(u32 keypair index, u32 count, u64 first counter), little-endian, one per
sealed counter block. Fails if two blocks of one keypair overlap, or if the
blocks hold fewer packets than the workers counted as sent (--sent).
"""

import argparse
import struct
import sys
from collections import defaultdict


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("log")
    p.add_argument("--sent", type=int, required=True, help="tx_data summed over the workers")
    a = p.parse_args()
    with open(a.log, "rb") as f:
        data = f.read()
    if len(data) % 16 != 0:
        print(f"nonce log: {len(data)} bytes, not whole records")
        return 1
    blocks = defaultdict(list)
    total = 0
    for index, count, first in struct.iter_unpack("<IIQ", data):
        blocks[index].append((first, count))
        total += count
    overlaps = 0
    for index, bs in blocks.items():
        bs.sort()
        end = 0
        for first, count in bs:
            if first < end:
                overlaps += 1
                if overlaps <= 5:
                    print(f"keypair {index:#010x}: counter {first} sealed again (previous block ends at {end})")
            end = max(end, first + count)
    print(f"nonce log: {len(data) // 16} blocks, {total} packets, {len(blocks)} keypairs, "
          f"{overlaps} overlaps; workers sent {a.sent}")
    if overlaps:
        return 1
    if total < a.sent:
        print("nonce log: fewer packets sealed than sent")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
