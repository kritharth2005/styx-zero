# 0053: Feature 5 E1, the single-flow ceiling without crypto

**Status:** check done, 2026-12-25. E1 passes in both directions, by a
wide margin. One question for the owner on the topology of the 3× target
(end).

## The null AEAD (testhooks only)

- `--test-null-aead` on `styx-engine-testhooks` sets `session::null_aead`
  before any thread starts. `SessionTable::encrypt` then writes an
  all-zero tag and leaves the payload as plaintext; `decrypt` accepts a
  packet only if its tag is all zero. Everything else (padding, counters,
  replay window, validators, allowed IPs) runs as usual. Handshakes are
  unchanged.
- The switch exists only in a fault-point copy of `styx::session`
  (`STYX_FAULT_POINTS`, `session/inject.hpp`), which only the testhooks
  program and its unit test (`NullAeadTest`) link, like the
  `styx::os`/`rt`/`engine` copies of decision 0025.
- `release-audit`: `null_aead` and `test-null-aead` are on the hook
  denylist, and the fixture contains both. `ReleaseAudit.NoHookNamesInEngine`
  and `.DenylistFindsFixture` pass on the release build (10 of 10
  release-audit tests); a byte scan finds the name 0 times in the release
  `styx-engine` and 3 times in the testhooks program.

## Method

- **Topology:** `run.sh ceiling engine styx` (new, by hand): engine to
  engine, both ends `styx-engine-testhooks` with `--test-null-aead`, W = 1
  each, GRO on the veth pair (so the receive side gets GSO batches, as in
  0044's `m5-gro`). One iperf3 TCP flow for 10 s each way, five runs each.
  A second run with the AEAD on (`STYX_CEILING_NULL=0`), three runs, is the
  control.
- **Engine build:** RelWithDebInfo with `-O3 -g -DNDEBUG` (testhooks are
  refused in Release), GCC 13, at `27887be` plus this change. The fault-point
  copy adds one call per worker wakeup (decision 0025); nothing per packet.
- **Machine:** i7-12700H on mains (checked), container on P-cores 0 to 11,
  kernel 7.3.6, governor `powersave`, turbo on (0050).

## Results (Gbit/s received; median, range)

| | A → B (A sends) | B → A (A receives) |
|---|---|---|
| Null AEAD, 5 runs | **24.09** (23.62 to 25.67) | **23.72** (23.38 to 24.53) |
| AEAD on (control), 3 runs | 6.44 (6.42 to 6.49) | 6.46 (6.43 to 6.52) |
| Feature 2's M5 baseline (0026), engine to kernel WireGuard | 1.66 | 2.55 |
| 3 × that | 4.98 | 7.65 |
| Null AEAD ÷ baseline | **14.5×** | **9.3×** |

Retransmits 0 in every run. Engine A's process CPU: 0.25 to 0.30 ns per
byte with the null AEAD (about 80 % of one core at 24 Gbit/s), 1.10 to
1.17 with the AEAD.

So with the AEAD free, one worker on each side carries one TCP flow at
about 24 Gbit/s: the serial part (TUN, segmenter, coalescer, UDP, the
kernel TCP stacks) leaves ample room above 3×. E1 is met; M1 may start.

## What else the runs show

- **Engine to engine with the AEAD on is already above 3× on send**
  (6.44 against 4.98) and at 2.5× on receive (6.46 against 7.65), at W = 1.
  The F2 baseline was taken against kernel WireGuard, whose side is the
  likely limit there: kernel to kernel is about 3.6 Gbit/s on this machine
  (0044), so against kernel WireGuard the receive target (7.65) is probably
  out of reach for any engine, and send (4.98) is above it too.
- The AEAD is the difference between 24 and 6.4 Gbit/s: about 75 % of
  engine A's CPU per byte (1.10 against 0.27 ns), close to the 90 % of
  worker cycles §1 rule 5 takes from 0045.

## For the owner: which topology the 3× target uses

§14's first row says "single TCP flow, each direction, netns, ≥ 3 × Feature
2's M5 baseline". The baseline (1.66 / 2.55) was against kernel WireGuard.
Measured against kernel WireGuard, both targets (4.98, 7.65) are above
kernel to kernel on this machine (about 3.6), so the far end likely caps
them there; I have not measured how fast kernel WireGuard sends alone.
Proposal: measure the 3× target engine to engine (this topology, GRO on,
the AEAD on), where the kernel side does not cap it, and keep the kernel
WireGuard and wireguard-go numbers as the §14 comparison. Note that on
that topology W = 1 already gives 3.9× send and 2.5× receive.
