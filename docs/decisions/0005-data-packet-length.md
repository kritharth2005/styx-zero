# 0005: Data packets are valid at any length of at least 32 bytes

**Status:** decided by the owner, 2026-11-24. Feature 1 document updated.
**Date:** 2026-11-24

## Context

The feature 1 document disagreed with itself about type 4 (transport data)
lengths:

- §1.5 said `pad16` pads "up to the next multiple of 16, but never past the
  tunnel MTU".
- §1.5's title ("32 + 16k bytes"), §6.1 step 2 (`(length − 16) % 16 == 0`)
  and the §8.1 EverParse sketch required the ciphertext to be a multiple of 16.

These cannot both hold. With an MTU of 1420 (not a multiple of 16), a
1420-byte inner packet is not padded, because padding to 1424 would exceed
the MTU. The message is 16 + 1420 + 16 = 1452 bytes, and
(1452 − 16) % 16 = 12. Step 2 would drop it. Styx would drop its own
full-MTU packets, and the §10.2 test "every inner length from 0 to MTU
round-trips" could not pass.

## What was checked

Both stock implementations pad to `min(ALIGN(len, 16), MTU)` and accept any
length from the minimum upwards:

| | Sender padding | Receiver length check |
|---|---|---|
| Linux, `drivers/net/wireguard/` at `8d7fe9885c62fc9a95bf55d9db244d9672a8aadc` | `send.c:141-159` `calculate_skb_padding`: `padded_size = min(mtu, ALIGN(last_unit, MESSAGE_PADDING_MULTIPLE))` (lines 157-158) | no multiple-of-16 check on receive |
| wireguard-go at `b3bc704ef0ee21a36298601a9e1e5ff90377ac52` | `device/send.go:419-432` `calculatePaddingSize`: rounds up to 16, then clamps to the MTU (lines 427-430) | `device/receive.go:147`: only `len(packet) < MessageTransportSize` (32) is dropped |

So the multiple-of-16 rule would also have dropped full-MTU packets from
stock peers. Under A1 that is an interop failure (§10.4).

## Outcome

- A type 4 message is valid when `length ≥ 32`. There is no other length
  rule.
- The sender pads the inner packet to `min(ALIGN(len, 16), MTU)`.
- Spec changes: §1.5's title and table, the `pad16` bullet in §1.5, §6.1
  step 2 and the §8.1 sketch (`where (len >= 32)`).
- The §10.2 padding test stays: every inner length from 0 to the MTU
  round-trips and the padding is stripped. The golden vectors include a
  full-MTU (1420-byte) packet whose ciphertext is not a multiple of 16.
- Unchanged: the receiver still recovers the inner length from the IP header
  and drops a plaintext whose IP length is inconsistent with it (§1.5).
