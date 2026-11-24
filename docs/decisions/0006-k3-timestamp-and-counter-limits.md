# 0006: K3, timestamp rounding, TAI64N base and REJECT_AFTER_MESSAGES

**Status:** decided. TAI64N base and counter limit chosen by the owner, 2026-11-24.
**Date:** 2026-11-24

## Context

Feature 1, K3: confirm against the Linux WireGuard source how initiation
timestamps are rounded, and use whatever the source says. The owner also
asked for `REJECT_AFTER_MESSAGES` to be checked against both stock
implementations. While reading the timestamp code, a difference in the
TAI64N base also turned up.

## Sources checked (2026-11-24)

- Linux, `torvalds/linux` at `8d7fe9885c62fc9a95bf55d9db244d9672a8aadc`
  (master, 2026-11-24), `drivers/net/wireguard/`.
- wireguard-go, `WireGuard/wireguard-go` at
  `b3bc704ef0ee21a36298601a9e1e5ff90377ac52` (master, 2026-10-24).

## Timestamp rounding: 2^24 ns, as the document assumed

| | Code | Value |
|---|---|---|
| Linux | `noise.c:508-509`: `now.tv_nsec = ALIGN_DOWN(now.tv_nsec, rounddown_pow_of_two(NSEC_PER_SEC / INITIATIONS_PER_SECOND))`; `messages.h:47`: `INITIATIONS_PER_SECOND = 50` | 10^9 / 50 = 2·10^7, rounded down to a power of two: 2^24 = 16 777 216 ns |
| wireguard-go | `tai64n/tai64n.go:17`: `whitenerMask = uint32(0x1000000 - 1)`; line 25: `nano := uint32(t.Nanosecond()) &^ whitenerMask` | clears the low 24 bits: 2^24 ns |

**Outcome:** nanoseconds are rounded down to a multiple of 2^24 ns. The
Styx rule's "one rounding step" (§2.3) is therefore 2^24 ns. The document
did not say what happens when a step would carry past one second. It now
says: move to the next whole second with zero nanoseconds. That keeps the
field a multiple of 2^24 and below 10^9, like every stock timestamp, and it
is still strictly greater than the previous value.

## TAI64N base: 2^62 + 10, not 2^62 (spec corrected)

§2.3 said the seconds field is `2^62 + seconds since the Unix epoch`. Both
implementations add 10 more (the TAI−UTC offset at 1970, following
https://cr.yp.to/libtai/tai64.html):

- Linux `noise.c:512`: `cpu_to_be64(0x400000000000000aULL + now.tv_sec)`
- wireguard-go `tai64n/tai64n.go:16`: `base = uint64(0x400000000000000a)`,
  used at line 24.

This does not break interop by itself, because a responder only compares a
peer's timestamp with that peer's earlier ones. But A1 says the protocol is
byte-for-byte WireGuard, and §10.1 cross-checks a vector against a real
capture.

**Decision (owner, 2026-11-24):** use `0x400000000000000a + seconds`. §2.3
is corrected, and the reference implementation and golden vectors use this
base.

## REJECT_AFTER_MESSAGES: keep 2^64 − 2^13 − 1

| | Definition | Value |
|---|---|---|
| Feature 1 §7 | 2^64 − 2^13 − 1 | 18 446 744 073 709 543 423 |
| wireguard-go | `device/constants.go:16`: `RejectAfterMessages = (1 << 64) - (1 << 13) - 1` | same as §7 |
| Linux | `messages.h:42`: `U64_MAX - COUNTER_WINDOW_SIZE - 1`, with `COUNTER_WINDOW_SIZE = COUNTER_BITS_TOTAL - COUNTER_REDUNDANT_BITS` = 8192 − `BITS_PER_LONG` (`messages.h:35-37`) | 2^64 − 8130 on 64-bit, 2^64 − 8162 on 32-bit |

The kernel allows 62 (64-bit) or 30 (32-bit) more messages per keypair.
The limit is local: it decides when a sender stops using a keypair
(Linux `send.c:381`, wireguard-go `device/send.go:344,357`) and when a
receiver rejects a counter (Linux `receive.c:302-303`, wireguard-go
`device/receive.go:453`). It is not a wire field. A Styx receiver would reject
only a kernel peer's last 62 counters before 2^64, which REKEY_AFTER_MESSAGES
(2^60) and REJECT_AFTER_TIME (180 s) keep from ever being reached.

**Decision (owner, 2026-11-24):** keep the §7 value on every target. It
matches wireguard-go and does not depend on the word size. Feature 1 §7 is
unchanged.
