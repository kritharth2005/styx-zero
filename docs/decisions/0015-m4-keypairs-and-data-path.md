# 0015: M4 keypairs, index table and data path

**Status:** in progress (M4).
**Date:** 2026-11-29

## Context

Feature 1 M4: slots and transitions (§4), RCU publication and reclamation,
the send path (§5), the receive path split into `decrypt` and `commit`
(§6), the replay window and allowed IPs. Done when the data-packet vectors
match and all tests in §10.2 and §10.3 pass under ASan and TSan.

The owner set the order on 2026-11-29: first the index table that replaces
the M3 linear scan (with a test of message 2 with an unknown index at 10k
peers); then the mlocked slab, sized at startup and failing loudly when
`RLIMIT_MEMLOCK` is too low, never falling back to unlocked memory; then
the benchmark harness with the first working send and receive path,
including a multi-sender case and a handshakes-per-second case.

## Index table (§4.1)

`src/styx/session/index_table.{hpp,cpp}`.

**Direct-mapped, no probing.** The low bits of an index select its slot,
and a slot holds at most one index. `allocate` draws random 32-bit values
until it finds one whose slot is free, which is §4.1's "draw random values
until one is free". Indices stay uniformly random over the free slots and
carry all 32 random bits. Two live indices can never be equal, because
equal indices map to the same slot.

- A slot is one `std::atomic<u64>`: index (32 bits), tag (2 bits: empty,
  reserved, handshake, keypair) and value (30 bits: a `PeerId` or a keypair
  slab slot). Readers get index, kind and value from a single acquire load.
  No reader can see a torn pairing, so `find` needs no lock, no seqlock and
  no retry loop.
- `find` is one load and one compare. A hash table with probing would need
  a chain walk and tombstones (deleted-slot markers) that must be cleaned
  up while readers are running.
- `allocate` claims a slot with a CAS from empty to reserved, so any thread
  may allocate. `bind_*` and `release` are plain release stores by the
  index's holder. A `live` counter on its own cache line enforces
  `max_live`. A full table makes `allocate` return empty, and the handshake
  fails cleanly (`HandshakeError::no_index`, `DropReason::no_index`), as
  §4.3 requires for a full slab.
- **Sizing:** `bit_ceil(4 × max_live)` slots, so at most a quarter are in
  use. A draw is rejected with probability ≤ 1/4, which means at most 4/3
  draws per index on average. More than 200 rejections in a row (below
  4^-200 by chance) means the random source is broken, and the process
  aborts. The memory cost is 8 bytes per slot: 2 MiB at 10k peers with 5
  indices each. Only the slots of live indices are touched on the data
  path, so the table size does not change the per-packet cache footprint.
- **Five indices per peer** at most: `previous`, `current` and `next`
  keypairs, our own pending initiation, and a new response's index before
  the older `next` it replaces is retired. The slot code (next step)
  computes `max_live` from the configured peer count.
- **Not an abstract class.** `find` is on the data path for every packet
  (invariant 2), so it is an inline member, not a virtual call. §4.1's
  "behind an interface" is the class's public API: a later feature replaces
  the implementation, not the calls.

**Engine.** `IndexAllocator` and the scan in `find_pending` are gone. An
index the engine allocates is bound to the peer's handshake
(`Kind::handshake`, value = `PeerId`): its own initiation's sender index
while pending, and the sender index of each response it sends. Message 2
and cookie replies find their peer with one `find`. A message 2 whose index
belongs to a handshake but is not that peer's pending initiation (for
example the index of a response we sent) is `unknown_index`, as before.

**Seam until the slots land:** the index in `Session::local_index` passes
to the caller, which binds it to the keypair or releases it. A cookie reply
to our response is matched while that index is still `Kind::handshake`.
Once it is bound to a keypair, the reply must be matched through the
keypair's peer; that is part of the slot step.

**Test.** `PipelineTest.UnknownIndexResponseCostsTheSameAt10kPeers` sends
2000 mac1-valid message 2s with an index nobody holds, to an initiator with
1 peer and to one with 10,000 peers, each with a pending handshake. It keeps
the best of 9 alternating runs and requires the 10k time to be under 1.5×
the 1-peer time. It also checks that no DH is spent and that the genuine
response still completes the handshake among the 10k peers. Measured on
2026-11-29 (Intel Core i7-12700H, GCC 16.2.1, frequency scaling not pinned; these are ratios for a test threshold, not benchmark results):

| Build | 1 peer | 10k peers, table | 10k peers, M3 scan |
|---|---|---|---|
| release | 0.21–0.31 µs | ratio 0.95–1.05 | 8.9 µs (ratio 36) |
| debug | 12 µs (–O0 BLAKE2s) | ratio 1.00–1.01 | 26 µs (ratio 2.2) |

Negative control: with the scan restored, the test fails in debug (ratio
2.8 at that run) and in release.

The first version of the test drew the 10k peer keys from a counter in
bytes 0–3. X25519 clamping clears the low three bits of byte 0, so those
keys collapsed into about 1,250 distinct peers, and the negative control
passed. The counter now sits in bytes 1–4, and the test checks that the
last `PeerId` is 9,999.

**Correction to an earlier estimate.** The status report before M4
estimated the M3 scan at "about 10k cache misses, around a millisecond" per
message 2 at 10k peers. The measured cost is 8.9 µs in release. The scan
reads at a constant stride, which the hardware prefetcher streams, so most
loads are not misses. It was still a 36× amplification for any sender of
mac1-valid packets, at about 112k packets per second to saturate the
handshake thread, so the fix stands.

## Locked memory and the secret slab (§4.3)

`src/styx/crypto/locked_memory.{hpp,cpp}` and `secret_slab.{hpp,cpp}`.

**`LockedRegion`.** The steps are `mmap` (anonymous, private), then
`madvise(MADV_DONTDUMP)`, then `mlock`, in that order. The region is
excluded from core dumps before anything can be written into it. If any
step fails, the region is unmapped and `create` returns a
`LockedMemoryError`. There is no fallback to unlocked memory (owner
decision, 2026-11-29). The error names the step, the errno, the
page-rounded request, the soft `RLIMIT_MEMLOCK` and the process's current
`VmLck`. `describe()` turns these into the startup log line, for example:

    mlock of 1048576 bytes failed (ENOMEM 12): RLIMIT_MEMLOCK is 65536 bytes,
    0 already locked; raise the limit or grant CAP_IPC_LOCK

`mlock` is issued as the raw system call (`syscall(SYS_mlock, ...)`), not
through libc. The sanitizer runtimes intercept `mlock()` and turn it into a
no-op that returns 0. The first local CI run caught it: under GCC 13 ASan,
the region lacked `VM_LOCKED` and the low-limit test "succeeded", a silent
fallback to unlocked memory in sanitizer builds. The kernel's answer is the
same in every build.

It does not compare the request against the limit before calling `mlock`.
With `CAP_IPC_LOCK` the kernel ignores the limit, so a pre-check would
wrongly refuse a privileged engine, and `mlock`'s own result is
authoritative. The region is zeroized with `Lib_Memzero0_memzero0` before
`munmap`.

Tests: `LockedMemoryTest.RegionIsLockedAndNotDumped` reads
`/proc/self/smaps` for the mapping and requires `VmFlags` `lo` (VM_LOCKED)
and `dd` (VM_DONTDUMP), and `Locked:` at least the request.
`TooLowMemlockLimitFailsLoudly` runs in a child (a GoogleTest death test).
The child drops root if it has it (root has `CAP_IPC_LOCK`), sets the soft
limit to 64 KiB and asks for 1 MiB. It requires an error at the `mlock`
step whose message names both numbers. Negative control: with the `mlock`
call removed, both tests fail.

**`SecretSlab` / `ObjectSlab<T>`.** These are fixed-count slots in one
`LockedRegion`. Slot sizes are rounded up to whole 64-byte lines, so
`alignas(64)` members fit and two slots never share a line. The free list
is a Treiber stack (a lock-free linked stack) whose head word packs a 32-bit
version tag with the slot, against ABA. `acquire` and `release` are
lock-free from any thread: the handshake thread allocates, and RCU
callbacks free. `release` zeroizes the slot before it rejoins the list, so
freed slab memory is always zero; the §10.3 zeroization test relies on
this. A full slab makes `acquire` return empty; there is no growth. The
free-list links are not secret and live in ordinary memory.

**Sizing.** The keypair slab is sized from the configured peer count: 3
slots per peer (`previous`, `current`, `next`), 1 per peer for a keypair
retired by a rekey and waiting out its RCU grace period, and retirement
headroom of `max(16, peers / 8)` (see "Retirement headroom" below). A
keypair is 1,280 bytes (two keys, two cache lines of atomics and a 1 KiB
replay window), so the slab costs 4.125 × 1,280 = 5,280 bytes per peer.
Under the common 8 MiB default `RLIMIT_MEMLOCK` (the limit on this host and
in the CI container) an engine without `CAP_IPC_LOCK` fits about 1,580
peers on keypairs alone. Above that, the engine must be given
`CAP_IPC_LOCK` or `LimitMEMLOCK=` (systemd); the error message says so.

The engine's own secrets moved into locked memory on 2026-11-30; see
"Engine secrets in locked memory" below, which also gives the startup
budget with them included.

## Inner packets (§1.5, §6.1 step 12)

Invariant 7 covers the decrypted plaintext: it is authenticated, but it is
still bytes from the network. `Wire.3d` gains `InnerIpv4` and `InnerIpv6`,
and `proto::InnerPacketView` runs `InnerIpv4` and then `InnerIpv6`. They
check only what the receive path relies on: the version nibble (as the
byte ranges 0x40–0x4F and 0x60–0x6F, which do not overlap, so at most one
validator accepts), and that the IP header's own length fits in the
plaintext. For IPv4, 20 ≤ total length ≤ plaintext length; for IPv6,
40 + payload length ≤ plaintext length. These are the rules of the
reference implementation's `strip_padding`. The IPv4 IHL and checksum are
not checked, as in the Linux receive path; the kernel's IP stack checks
them after the TUN device. A fuzz target (`fuzz_wire_inner`) checks the
view against an oracle written from §1.5.

## Replay window (§6.2)

`src/styx/session/replay.hpp`. The algorithm is wireguard-go's
`replay.Filter` (RFC 6479: 128 u64 words, window 8128, limit
2^64 − 2^13 − 1), from the version `tools/xcheck` pins. Its test cases,
which are themselves ported from the Linux self-test, are ported in
`tests/session/replay_test.cpp`: the 34 numbered cases and the 6 bulk
cases. Each case also checks that the read-only pre-check (§6.1 step 5)
predicts the authoritative answer (step 7) and changes nothing.

Every word is a `std::atomic<u64>` with relaxed loads and stores. The
pre-check runs on any thread while the ordered stage writes, and plain
words would be a data race (undefined behaviour). On x86-64 and AArch64 a
relaxed aligned 64-bit load or store compiles to a plain `mov` or `ldr`/`str`.
The single writer never needs a read-modify-write instruction, so the
atomics cost nothing. A stale pre-check is harmless in both directions: it
can let a duplicate reach the AEAD (step 7 then drops it), or drop a packet
the window had just moved past.

## Slots, publication and reclamation (§4.1–§4.3)

`src/styx/session/sessions.{hpp,cpp}`, `keypair.hpp`, `rcu.hpp`.

**One word per peer.** `previous`, `current` and `next` are three 21-bit
slab slot numbers packed into one `std::atomic<u64>`. Every §4.2
transition is one compare-and-swap of that word:

| Transition | Who | CAS |
|---|---|---|
| initiator's handshake completes | handshake thread | (p, c, n) → (c, new, n); retire p |
| responder's handshake completes | handshake thread | (p, c, n) → (p, c, new); retire n |
| first authenticated packet under next | peer's ordered stage | (p, c, k) → (c, k, ∅); retire p |
| 540 s with no handshake | control thread | exchange with (∅, ∅, ∅); retire all |

The handshake thread and the ordered receive stage both change slots, and
the spec keeps them on separate threads (§6.1, invariant 5). With one word
and a CAS, neither ever waits for the other (invariant 10); a per-peer lock
would make the data path wait whenever the handshake thread was descheduled
while holding it. Readers (`encrypt`, `slots`) see either the old or the
new triple, never a mix. Whoever's CAS removes a keypair retires it: it is
released from the index table, so no new reader finds it, and its free is
deferred with `call_rcu`. The RCU callback runs `~Keypair` (the `Secret`
destructors zeroize the keys) and then the slab zeroizes the whole slot.
Keys are therefore zeroed only after every reader that could hold the
keypair has left its read-side section (§4.3, invariant 6).

21 bits allow 2,097,151 keypair slots, about 500k peers at the default 4
per peer; `create` asserts the limit.

**Install order.** The keypair is fully written, then published in the
slot word (CAS, release), then bound in the index table (release store).
A packet can find a keypair by index only once it is in its slot. That
matters for promotion, which checks `next`.

**`RcuReadLock` per batch.** urcu-memb's read lock is an out-of-line call
(Styx does not define `_LGPL_SOURCE` to inline liburcu's LGPL code into
the engine). `encrypt`, `decrypt` and `commit` assert that a read-side
section is active; the caller takes it once per batch.

**`Outcome` carries a `Keypair*`, not keys.** In M3 the engine returned
the session keys in its `Outcome`. Now it installs the keypair (§3 step 10)
and returns a pointer into the slab, so the keys exist in one place, in
locked memory. A cookie reply to a response we sent is matched through the
keypair's peer once the index has been rebound to the keypair. This closes
the seam noted under the index table above.

**A full slab fails cleanly**, never by allocating. For the responder, the
index is released and the initiation dropped (`DropReason::no_keypair`).
For the initiator, the pending handshake was already consumed by
`consume_response`, so it is lost, its index is released, and the caller
retries as after any failed handshake. `SessionsTest.ReclamationStress`
rekeys 200 times in a tight loop while three threads encrypt. That retires
keypairs faster than grace periods end, so installs do find the slab full;
the test retries after `wait_for_reclamation()` and records how often.
Real rekeys come every 120 s per peer; how many can land inside one grace
period is the subject of "Retirement headroom" below.

**Counter blocks (§5).** One `fetch_add(n)` per batch, as the spec says.
The block must lie entirely below `REJECT_AFTER_MESSAGES`. Threads racing
at the limit can push the counter past it by up to their batches, and a
`fetch_add` that wrapped past 2^64 would reuse nonces. That cannot happen
in practice: reaching 2^64 − 2^13 takes about 5,800 years at 100 Mpps, and
a keypair is unusable after 180 s. Tests that exercise the limit set
`send_counter` directly.

**Not done here (later features):** the ordered per-peer receive stage
itself (feature 5); `commit` assumes its caller provides one thread at a
time per peer. Acting on `rekey_wanted`, `needs_confirmation` and
`endpoint_candidate` belongs to feature 3.

## Retirement headroom (owner decision 2026-11-30)

**Context.** The first slab size was `4 × peers + 16`: the fourth slot per
peer holds the keypair a rekey retires, and the fixed 16 covered extra
rekeys inside one grace period. A retired keypair keeps its slot until its
grace period ends, and a grace period lasts as long as the slowest reader
section (a descheduled data-path thread can stretch it far beyond the usual
milliseconds). After an outage, every peer reconnects at about the same
time, and peers whose two sides both initiate (§10.4) install two keypairs.
A fixed 16 does not grow with that: at 256 peers, 32 double handshakes in
one grace period leave 16 failing with `no_keypair`.

**Decision (owner).** Headroom scales with the peer count:
`keypair_slots_for(peers) = 4 × peers + max(16, peers / 8)`
(`SessionTable::retirement_headroom`). Within one grace period, starting
with all three slots of every peer full, the slab absorbs one completed
handshake per peer plus a second one for one peer in eight. Beyond that,
the extra handshakes fail cleanly with `no_keypair` and are retried as
after any failed handshake (§4.3); no install ever allocates.

**Cost.** 1/8 slot per peer, 160 bytes of locked memory per peer (about 3%
of the keypair slab). At 10,000 peers: 1,250 slots, 1.6 MB.

**Test.** `ReconnectTest.MassReconnectInsideOneGracePeriodNeverRunsOutOfKeypairs`
(`tests/session/reconnect_test.cpp`): 256 peers through a real
`HandshakeEngine`. Each peer starts with `previous`, `current` and an
unconfirmed `next` all full. A second thread holds a read-side section open
for the whole reconnect, so no grace period can end. Every peer completes
one handshake (even peers as initiator, odd peers as responder) and every
eighth peer a second (simultaneous initiation): 288 installs. It asserts
that none fails with `no_keypair`, that all 288 retired keypairs are still
in the slab when the window closes (so the window really was one grace
period), and that they are reclaimed after it. Negative control: with the
old `4 × peers + 16`, exactly 16 handshakes fail. Each remote end is built
from the Noise functions directly, so 256 remotes need no session tables
or locked memory of their own.
`SessionsTest.DefaultSlabHeadroomScalesWithPeers` pins the formula.

## Engine secrets in locked memory (owner decision 2026-11-30)

**Context.** Until now only keypairs were in the slab. The engine's own
secrets were in `HandshakeEngine`'s ordinary memory, as in M3. §4.3 asks
for "keypairs and other secrets" in locked memory. The owner asked for
the static key, PSKs, the static-static DH, pending ephemerals and the
cookie secret, counted in the startup `RLIMIT_MEMLOCK` sizing and named
in its error message.

**What moved.** `HandshakeEngine` now holds two `crypto::LockedArray`s
(new: a fixed-capacity array of `T` in one `LockedRegion`, constructed in
place, never grown, zeroized on unmap):

- `Secrets`, exactly one: the static private key (`StaticIdentity`), the
  `CookieChecker` (cookie secret R and the reply key), the Noise
  `Scratch`, and the working state of the one handshake being computed:
  the consumed message 1 (`ResponderState`), the session keys before
  they are installed (`Session`), and the initiator's ephemeral before it
  is copied into `pending`. These three were stack locals in M3. Moving
  them here costs nothing (the handshake thread computes one handshake at
  a time) and keeps every intermediate secret off the stack. A guard wipes
  the working state on every return from `create_initiation`,
  `on_initiation` and `on_response`.
- `PeerSecrets`, one per peer: `PeerKeys` (PSK and precomputed
  static-static DH), the `CookieGenerator` (its stored cookie keys mac2),
  and the pending initiation (`InitiatorState`: ephemeral, chaining key,
  hash).

What is not secret stays in ordinary memory: timestamps, flood and
cookie-matching state, the public-key map, and the rate limiter (its hash
key only spreads buckets; it is not a protocol secret). `HandshakeEngine`
can still move: moving hands over the mappings, and no secret changes
address.

**API change.** The constructor became
`HandshakeEngine::create(...) -> std::expected<HandshakeEngine, MemlockError>`,
since locking can fail. Capacity is `sessions.max_peers()`; `add_peer`
asserts it (the contract was already "`sessions` must have room for every
peer added"). Call sites in tests, fuzz targets and the benchmark use
`.value()`, as they already did for `SessionTable::create`.

**Startup budget and the error message.** `session::memlock_budget(peers)`
(`src/styx/session/memlock.{hpp,cpp}`) is the page-rounded sum of the
keypair slab (`SessionTable::locked_bytes`) and the handshake secrets
(`HandshakeEngine::locked_bytes`). Both `SessionTable::create` and
`HandshakeEngine::create` now fail with `MemlockError`, which carries the
`LockedMemoryError` cause and the budget. Whichever region fails first,
the message names the whole requirement, so an operator raises the limit
once:

```
mlock of 28672 bytes failed (ENOMEM 12): RLIMIT_MEMLOCK is <limit> bytes,
<n> already locked; for 64 peers the engine locks <total> bytes at startup
(keypair slab <k>, handshake secrets <h>): raise RLIMIT_MEMLOCK to at least
<total> bytes (LimitMEMLOCK= under systemd) or grant CAP_IPC_LOCK
```

Still no pre-check against the limit before `mlock` (see above: with
`CAP_IPC_LOCK` the limit does not apply).

**Numbers** (x86-64, 4 KiB pages). Handshake secrets cost about 311
bytes per peer plus one page for `Secrets`, against 5,280 for the keypair
slab: 6% more locked memory.

| Peers | Keypair slab | Handshake secrets | Total |
|---|---|---|---|
| 1 | 28,672 | 8,192 | 36,864 |
| 1,000 | 5,283,840 | 319,488 | 5,603,328 |
| 1,500 | 7,921,664 | 475,136 | 8,396,800 |
| 10,000 | 52,801,536 | 3,125,248 | 55,926,784 |

Under the 8 MiB default `RLIMIT_MEMLOCK`, an engine without
`CAP_IPC_LOCK` now fits 1,498 peers (1,588 on keypairs alone).

**Tests** (`tests/session/memlock_test.cpp`,
`tests/crypto/locked_array_test.cpp`):

- `MemlockTest.EngineSecretsAreLockedAndNotDumped`: the static key,
  cookie secret, PSK, static-static DH, pending ephemeral, stored cookie
  and the working state's ephemeral and session keys all lie in a mapping
  whose `VmFlags` include `lo` and `dd`, and moving the engine does not
  move them. The locations come from
  `HandshakeEngine::secret_locations`, a test-only accessor.
- `MemlockTest.BudgetIsWhatTheEngineLocks`: `VmLck` grows by exactly
  `keypair_slab` when the table is created and by exactly `total()` once
  the engine is created too (300 peers).
- `MemlockTest.TooLowLimitNamesTheWholeStartupBudget`: in a child that
  has dropped root, the limit leaves room for the keypair slab only. The
  table is created, the engine fails at `mlock`, and the message names the
  peer count, the total, both parts, and `CAP_IPC_LOCK`.
- `LockedArrayTest.*`: in-place construction, `pop_back`, destruction
  last first, and a move that keeps element addresses.

Negative control: with the `mlock` system call removed, all three
`MemlockTest` cases fail.

## Tests added for §10.2 and §10.3

| Spec item | Test |
|---|---|
| nonce uniqueness across handshakes and rekeys, both sides | `SessionsTest.NoKeyNonceReuseAcrossDirectionsAndRekeys` |
| replay window cases, forged counter leaves it unchanged | `ReplayTest.*`, `SessionsTest.ForgedPacketLeavesWindowAndBufferUnchanged` |
| every §4.2 row; responder never sends under next | `SessionsTest.InitiatorInstallsIntoCurrentResponderIntoNext`, `ResponderNeverSendsUnderNext`, `FirstAuthenticatedPacketUnderNextPromotesIt`, `RekeyAtTheInitiatorShiftsCurrentToPrevious`, `KeypairOlderThanRejectAfterTimeIsUnusable`, `RetireAllWipesEverySlot` |
| a replayed initiation never replaces current | `SessionsTest.UnconfirmedHandshakeNeverReplacesCurrent` (installs only reach next) and M3's `PipelineTest.ReplayedOrOlderTimestampIsRejected` (the replay never gets that far) |
| padding, every inner length 0 to MTU | `SessionsTest.EveryInnerLengthRoundTripsWithPaddingStripped` |
| allowed IPs check the inner source | `SessionsTest.InnerSourceOutsideAllowedIpsIsDropped`, `AllowedIpsTest.*` |
| 64-bit counters on the 32-bit build | `SessionsTest.BatchUsesConsecutiveCountersAndRespectsTheLimit` (counter 2^32 + 5, on i386 in CI) |
| non-elidable zeroize, inspected in freed slab memory | `SessionsTest.RetiredKeypairMemoryIsZeroAfterReclamation` (keys intact inside the read section, every byte zero after reclamation) |
| reclamation stress under ASan and TSan | `SessionsTest.ReclamationStress` |
| low-order and all-zero X25519 results rejected (M2/M3) | `X25519Test.AllZeroResultIsRejectedAndLeavesZeroOutput`, `MakePeerKeysTest.RejectsALowOrderPeerKey` |
| cookie bound to source IP and port (M3) | `CookieTest.Mac2RoundTripBoundToIpAndPort` |
| data-packet vectors | `HandshakeVectorsTest.PskZero`, `PskNonzero`: all 12 packets byte for byte. Negative control: without the MTU cap on padding, the four full-MTU packets fail |
| fuzz: data receive path through commit() | `fuzz_data_receive` |

## Teardown race found by TSan (2026-11-30)

The benchmark's smoke run under TSan reported a race between
`~SessionTable` freeing the slab and the RCU callback thread still inside
`SecretSlab::release()`. There were two causes, both in teardown:

1. The first destructor skipped `rcu_barrier` when `slab_.in_use()` read
   0. That counter is a relaxed statistic, so reading 0 says nothing about
   whether the callback thread has finished. The destructor now waits
   whenever the table ever retired a keypair.
2. Even after `rcu_barrier()` returns, the C++ memory model may give no
   happens-before from the callbacks. liburcu 0.15.7 waits with
   `cmm_smp_mb(); uatomic_load(&barrier_count)`, a full fence *followed by*
   a relaxed load; an acquire edge needs the fence after the load.
   *Corrected 2026-11-30 while drafting the upstream report:* the first
   version of this entry said the gap could also bite on AArch64 hardware.
   It cannot in our configuration (`--enable-compiler-atomic-builtins`):
   right after the loop, `urcu_ref_put()` ends in a seq_cst thread fence on
   every architecture except x86, which supplies the edge. On x86,
   `builtins-x86.h` drops that fence, so the model has no edge, but TSO
   hardware orders the loads anyway. What remains is a gap in the model on
   x86 and a TSan report everywhere (TSan does not model fences). The
   workaround below is still needed for TSan and for the model. Draft
   upstream report with a reproducer:
   [`docs/upstream/liburcu-rcu-barrier-ordering.md`](../upstream/liburcu-rcu-barrier-ordering.md)
   (pristine 0.15.7 under TSan: 5 of 5 runs report; with an acquire load
   of `barrier_count`: 5 of 5 clean). Not filed: owner review first.
   `SessionTable::wait_until_reclaimed()` adds its own edge: each reclaim
   callback's last access to the table is a release increment of
   `reclaimed_`, and the waiter acquires it until it equals `retired_`. The
   destructor, the tests that inspect freed slab memory, and the benchmark
   use it.

The session tests did not show the race under TSan (timing); the
benchmark's teardown did, three reports per run. With the fix, three runs
are clean and the TSan preset passes 133 of 133. The upstream report is
drafted (see point 2) and waits for the owner's review, like the alignment
report in decision 0002.

## Benchmark harness (§11)

`bench/bench_main.cpp`, target `styx_bench`, built in every preset. ctest
runs `bench.smoke` (`--quick`) in every preset, so the harness also runs
under ASan, UBSan and TSan, and the smoke run fails if a single-thread hot
path allocates. Real numbers come only from the release preset, run by
hand: `build/release/bench/styx_bench --cpu 2 [--csv]`.

Method (Hoefler and Belli, SC 2015): one warm-up, then 31 repetitions per
case. The report gives the median and IQR per operation, in ns and in user
cycles (`perf_event_open`). The header prints the CPU model, pinned CPU,
worker CPUs, governor, frequency limits, turbo state, compiler and flags. A
replaced global `operator new` counts heap allocations in each measured
region. Multi-thread workers go one per physical core (package and
`core_id` from sysfs). The first version let workers inherit the main
thread's single-CPU pin, and then hyperthread siblings; both looked like a
counter-contention problem that was not there.

Under TSan the allocation counter is off: TSan's runtime defines the
replaceable `operator new`/`delete` itself, so the bench cannot replace them
there, and its allocation column reads n/a. The other sanitizer presets
still check it. On this hybrid CPU the generic cycles event does not count
on E-cores; a row pinned to one shows n/a for cycles, not 0.

`bench/.clang-tidy` inherits the repository config and turns off three
checks for the harness only, with the reason for each written there:
magic numbers (the sizes and counts are the experiment's parameters),
non-const globals (the allocation counter must be global for the replaced
`operator new`), and cognitive complexity (each case keeps its setup and
timed loop together). Every other check applies. Owner to confirm.

Cases: `aead/<n>` (HACL\*'s AEAD alone, the floor); `rx/<n>`
(`decrypt` + `commit`, n = 64, 512, 1420); `tx/batch<N>` (`encrypt` of N =
1, 8, 64 packets of 1420 bytes); `tx-mt/<T>x<N>` (T threads on one keypair);
`handshake/full` (`create_initiation` + `on_initiation` + `on_response` on
one core, not under load, with the responder's share timed separately).

**Baseline, 2026-11-30.** Intel Core i7-12700H, CPU 2 (P-core),
`powersave` governor with turbo enabled (not pinned: ns values vary run to
run, cycle counts agree within 0.3% across three runs), GCC 16.2.1,
`-O3 -DNDEBUG`, release preset. Cycles per operation, median:

| Case | Cycles | Cycles/byte | Styx overhead over the AEAD |
|---|---|---|---|
| aead/64 | 1,662 | 26.0 | — |
| aead/512 | 1,851 | 3.62 | — |
| aead/1420 | 3,736 | 2.63 | — |
| rx/64 | 1,837 | 28.7 | 175 |
| rx/512 | 2,049 | 4.00 | 198 |
| rx/1420 | 3,939 | 2.77 | 203 |
| tx/batch1 | 3,748 | 2.64 | 12 |
| tx/batch8 | 3,739 | 2.63 | 3 |
| tx/batch64 | 3,740 | 2.63 | 4 |
| handshake/full | 847,251 | — | — |

- The fixed cost at small sizes (about 1,660 cycles at 64 bytes) is
  inside the AEAD, not Styx. Styx's whole receive path (validator parse,
  index lookup, both replay checks, inner-packet validator, allowed-IP
  match) costs about 200 cycles, roughly 45 ns at 4.6 GHz. That matches
  §11's "tens of nanoseconds". Sending adds 3 to 12 cycles. No allocation
  on either path.
- Batching saves about 9 cycles per packet (batch 1 versus 8). The
  per-batch work (slot load, `fetch_add`, RCU assert) is small against the
  AEAD, so larger batches will pay off mainly through the I/O of feature 4,
  not here.
- **Multi-sender, one keypair:** 0.97, 1.84, 2.97 and 2.76 Mpps at 1, 2, 4
  and 8 threads. Batch 1 and batch 64 agree within 3% at every thread
  count. If sharing `send_counter` cost anything measurable, batch 1 (one
  `fetch_add` per packet) would be far worse than batch 64 (one per 64), so
  the shared counter is not the limit. The fall from 4 to 8 threads is
  hardware: workers 7 and 8 are E-cores (3.5 GHz maximum), and all-core
  turbo is lower than single-core. This harness has no cycle counters per
  thread, so the frequency effect is inferred, not measured.
- **Handshakes:** 847k cycles per full handshake with both sides on one
  core, about 4,400 per second at the frequency of that run. The responder
  alone (`on_initiation`: 3 variable-base and 1 fixed-base X25519, plus the
  BLAKE2s and AEAD work) took 110–114 µs, about 9,000 per second per core.
- **For later features:** ChaCha20-Poly1305 at 2.63 cycles/byte is the
  data path's cost at full MTU, and HACL\* at this commit has no AVX-512
  path (decision 0001, revisit in feature 5). No other AEAD implementation
  was measured on this machine, so there is no comparison figure here.
