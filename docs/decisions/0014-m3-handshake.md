# 0014: M3 handshake, cookies and responder pipeline

**Status:** done (2026-11-25). The fuzz campaign result is recorded below.
**Date:** 2026-11-24

## Context

Feature 1 M3: initiator and responder, the responder pipeline (§3), cookies
(§2.4) and timestamps (§2.3). M3 is done when the C++ reproduces every
handshake vector byte for byte, and the responder-pipeline fuzz targets run
clean under ASan and UBSan for at least one CPU-hour each. The owner added
four requirements:

- constant-time comparison of mac1, mac2 and the AEAD tags;
- the ephemeral and intermediate keys zeroed on every exit path, errors
  included;
- a timestamp that is not newer than the last one from that peer is rejected;
- a test of the pipeline's order under load: mac1, then the cookie, then the
  rate limit, then the DH.

## Layout (`src/styx/session/`)

| File | Role |
|---|---|
| `noise.{hpp,cpp}` | The §2.2 message computations, by hand on the M2 wrappers (K1): `create_initiation`, `consume_initiation_static` (§3 step 5), `consume_initiation_timestamp` (step 7), `create_response` (step 10), `consume_response` |
| `cookie.{hpp,cpp}` | `CookieChecker` (mac1, mac2, cookie replies, secret R rotated every 120 s) and `CookieGenerator` (per peer: adds the MACs, stores the cookie for 115 s) |
| `tai64n.{hpp,cpp}` | TAI64N with the 2^62 + 10 base and 2^24 ns rounding, and the Styx rule's `TimestampSource` |
| `rate_limiter.{hpp,cpp}` | §3 step 4 token bucket |
| `handshake.{hpp,cpp}` | `HandshakeEngine`: the §3 pipeline, the initiator's side, cookie replies |
| `random.{hpp,cpp}` | `RandomSource` (`getrandom(2)` in production; queued bytes in tests) |

`core/time.hpp` adds `MonoTime` and `WallTime`: the library never reads a
clock (§7). `crypto/ct.hpp` adds `ct_equal`.

## The owner's requirements

**Constant-time comparisons.**

- mac1 and mac2 are compared with `crypto::ct_equal`. It ORs the XOR of
  every byte pair, with an empty `asm volatile` on the accumulator in each
  iteration, so the compiler cannot prove that the remaining iterations
  cannot change the result and turn the loop into an early-exit compare.
  Release disassembly with GCC 16 and Clang 19.1.1 (2026-11-24) shows a loop
  of load, xor, or and increment whose only branch compares the index with
  the length. The result comes out through `sete`. The other branches test
  only the (public) lengths.
- AEAD tags (the encrypted static, timestamp, "nothing" and cookie) are
  compared inside HACL\*'s decryption. In all three implementations (scalar,
  SIMD128, SIMD256), `Hacl_AEAD_Chacha20Poly1305*_decrypt` ANDs together 16
  `FStar_UInt8_eq_mask` results. That function is a branch-free
  arithmetic mask marked `KRML_NOINLINE`. The only branch is on the final
  result, which reveals nothing but pass or fail.

**Zeroization on every exit path.** Every intermediate secret of a Noise
computation lives in a `Scratch`: working copies of C and H, k, τ, the DH
result, and the responder's ephemeral E_r. A guard wipes it when the
function returns, by any path (there are no exceptions, so every return runs
destructors). State that outlives a call (`InitiatorState`,
`ResponderState`) is made of `Secret` members. Each step that can fail
wipes its state on failure, with one deliberate exception: a failed message 2
leaves the initiator's pending state exactly as it was, so a forged response
cannot cancel the handshake. After the split (§2.2), C, H and the initiator's
E_priv are zeroed. The engine also wipes its scratch on every return from a
pipeline call, which covers the E_r it draws itself.

Limit: this covers Styx's own temporaries and every value handed to HACL\*.
Stack copies inside HACL\*'s functions (for example the Curve25519 ladder's
locals) are HACL\*'s to clear. HACL\* zeroes some of them (BLAKE2s
`update_last`, for instance), not all.

**Timestamps.** §3 step 8 drops an initiation whose timestamp is not
strictly newer than the greatest one accepted from that peer, by numeric
comparison of the 12-byte big-endian encoding. The greatest timestamp is
updated only after the initiation is fully accepted (step 10). Test:
`PipelineTest.ReplayedOrOlderTimestampIsRejected` covers a replay with an
equal timestamp and an older timestamp in a fresh message.

**Order under load.** `tests/session/pipeline_test.cpp`:

These tests changed with the rate-limit decision below (2026-11-29); the
table describes them as they are now.

| Test | Shows |
|---|---|
| `UnderLoadMac1IsCheckedBeforeTheCookie` | bad mac1 under load: dropped, no cookie reply, no randomness drawn (the cookie secret would be), no DH |
| `UnderLoadTheCookieComesBeforeTheRateLimit` | 50 mac1-valid initiations without mac2 under load each get a cookie reply with no DH; the source's bucket is still full afterwards (five cookie-carrying initiations are then accepted) |
| `TheRateLimitComesBeforeTheDh` | under load, with a valid cookie and the bucket empty, a valid initiation is dropped as `rate_limited` and the DH counter does not move; another source has its own bucket |
| `Mac1FailuresDoNotConsumeTokens` | under load, 100 bad-mac1 messages leave the bucket full |
| `NotUnderLoadTheRateLimitDoesNotApply` | not under load, step 4 is skipped and the bucket is left untouched |

The DH counter is `Scratch::dh_operations`, incremented at each X25519 call in
the handshake.

## Other decisions

- **The rate limit applies only under load** (owner decision, 2026-11-29,
  matching WireGuard). §3 lists step 4 without a condition, and M3 first
  rate-limited every initiation. That made many peers behind one NAT
  address share 20 initiations per second even when nothing was under
  attack: after an outage, 100 clients behind one carrier-grade NAT would
  get about 5 handshakes through and wait for `REKEY_TIMEOUT` retries.
  Not under load, step 4 is skipped and the bucket is not touched. Under load
  the order stays mac1, cookie, rate limit, DH. Tests:
  `PipelineTest.NotUnderLoadTheRateLimitDoesNotApply` (40 initiations from
  one address in 840 ms are all answered, and the bucket is still full when
  load starts), and `TheRateLimitComesBeforeTheDh` and
  `Mac1FailuresDoNotConsumeTokens` now run under load with a valid cookie.
  Negative control: with the `under_load` condition removed,
  `NotUnderLoadTheRateLimitDoesNotApply` fails.
- **Rate-limiter structure:** a set-associative table (default 1024 sets ×
  4 ways), allocated once. A source maps to a set by keyed BLAKE2s of
  length ‖ key, with a random key, so an attacker cannot aim many
  sources at one victim's set. A full set evicts its least recently used
  entry; an evicted source starts again with a full bucket, so eviction can
  let a victim through at most one extra burst
  (`RateLimiterTest.FloodOfOtherAddressesBoundsTheVictimToOneBurst`).
- **Bucket key** (owner decision, 2026-11-29): the full address for IPv4, and
  the /64 prefix for IPv6. One host usually holds a whole /64, so per-address
  IPv6 buckets would let one attacker use 2^64 buckets. The key lengths (4
  and 8 bytes) are hashed and compared, so an IPv4 address never shares a
  bucket with an IPv6 prefix. Test: `RateLimiterTest.Ipv6BucketsArePerSlash64`.
- **Defaults:** 20 initiations per second and a burst of 5 are in
  `proto/constants.hpp` (§3).
- **Cookie input:** IP ‖ port big-endian (§2.4, as in Linux). wireguard-go
  uses little-endian; the difference cannot affect interop (decision 0007).
- **Threading:** the engine is owned by the handshake thread (§6.1,
  invariant 5) and is not thread-safe.
- **Seams for M4:** `IndexAllocator` stands in for the index table (§4.1).
  `find_pending` is a linear scan over the configured peers, until the index
  table replaces it. The engine returns the new `Session` in its `Outcome`,
  and installing it in a peer's slots (§4.2) is M4.
- **Cookie replies are not rate-limited.** Step 3 comes before step 4 by
  design. A reply (64 bytes) is smaller than the initiation it answers
  (148 bytes), so it cannot amplify traffic.
- **mac2 is always computed when under load,** even when it is all zeros.
  This avoids a shortcut whose timing would differ.

## Verification (2026-11-24)

- **K1:** `HandshakeVectorsTest.{PskZero,PskNonzero,CookieFlow}` drive two
  real engines with the vectors' keys, ephemerals, indices, clock, cookie
  secret, nonce and source. Every message, the cookie reply and the
  transport keys match byte for byte, and
  `InitiatorStateAfterMessage1` matches C and H. The queued RNG fails the
  test on any unplanned draw.
- **Negative controls,** each caught by the named tests:

| Mutation | Caught by |
|---|---|
| rate limit moved before the cookie | `UnderLoadTheCookieComesBeforeTheRateLimit` |
| mac1 check removed from the initiation path | `UnderLoadMac1IsCheckedBeforeTheCookie`, `Mac1FailuresDoNotConsumeTokens` |
| DH moved before the rate limit | `TheRateLimitComesBeforeTheDh` |
| timestamp `>=` instead of `>` | `ReplayedOrOlderTimestampIsRejected` |
| scratch guard does nothing | all seven zeroization tests and `InitiatorStateAfterMessage1` |
| responder state kept on a timestamp failure | `ConsumeTimestampError` |
| `create_response` keeps the consumed state | three zeroization tests |
| a forged message 2 wipes the pending state | `ForgedResponseLeavesThePendingHandshake`; `fuzz_handshake_initiator_response` (in 0.08 s) |
| flood rule disabled | `InitiationFloodIsDropped` |

  Removing the state guard from `consume_initiation_static` is not
  observable: that function writes its state only on success, so there is
  nothing to wipe on failure. The guard stays as a defence.
- **Fuzzing:** three targets in `fuzz/handshake_fuzz.cpp` (responder
  pipeline, message 2 at the initiator, cookie replies). They use the vector
  identities so the golden messages are seeds. Each input is fed as is, and
  also with mac1 recomputed for the receiver: mac1 covers every byte
  before it, so without that, mutations never get past step 2. The first
  version lacked the recomputed copy, and the forged-response control above
  went undetected until it was added.
- Campaign: see below.

## Fuzz campaign (M3 done-when)

Run on 2026-11-24/25 against commit `3f30c82` with a clean tree, in the
CI image (`styx-ci:24.04`), Clang 19, `fuzz` preset (libFuzzer + ASan +
UBSan, `halt_on_error=1`). The three targets ran in parallel, one core each,
with `-max_total_time=3600 -max_len=256`, seeded from
`tests/vectors/generated/fuzz_seeds`. Script: `build/fuzz-campaign/run.sh`
(not committed).

| Target | Runs | Time | exec/s | cov | ft | Corpus | Findings |
|---|---|---|---|---|---|---|---|
| `fuzz_handshake_responder` | 13,959,619 | 3601 s | 3876 | 433 | 843 | 17 | none |
| `fuzz_handshake_initiator_response` | 6,278,086 | 3601 s | 1743 | 404 | 568 | 13 | none |
| `fuzz_handshake_cookie_reply` | 6,739,935 | 3601 s | 1871 | 352 | 369 | 7 | none |

Each target exited 0; the artifact directories are empty, and no ASan,
UBSan, leak, timeout or OOM report appears in the logs. Coverage stopped
growing early (the responder reached its final `cov` before 2^23 runs), as
expected: past mac1 every mutation of an encrypted field fails the AEAD tag,
so the reachable code is the parse and drop paths plus the seeds' accepted
paths. The per-input invariants (scratch wiped after every call; the genuine
message 2 still completes after any fuzzed one) held throughout.

M3's done-when is met: the vectors match byte for byte (K1) and each
responder-pipeline target ran one CPU-hour clean under ASan and UBSan.
