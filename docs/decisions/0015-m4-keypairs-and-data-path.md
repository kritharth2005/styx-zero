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

**Sizing (next step).** The slot step sizes the keypair slab from the
configured peer count: 3 slots per peer (`previous`, `current`, `next`), 1
for a new keypair that exists before the one it displaces is retired, and
headroom for retired keypairs waiting out an RCU grace period. Each keypair
holds two keys, two cache lines of atomics and a 1 KiB replay window, about
1.3 KiB. At 4 per peer that is about 5.4 KiB per peer, so under the common
8 MiB default `RLIMIT_MEMLOCK` (the limit on this host and in the CI
container) an engine without `CAP_IPC_LOCK` fits about 1,500 peers. Above
that, the engine must be given `CAP_IPC_LOCK` or `LimitMEMLOCK=` (systemd);
the error message says so.

**Not yet in locked memory:** the engine's own secrets (static private key,
PSKs, the precomputed static-static DH, pending ephemerals, the cookie
secret) live in `HandshakeEngine`'s ordinary memory, as in M3. §4.3 asks for
"keypairs and other secrets" in the slab. Moving the peer table into a
`LockedRegion` is planned within M4, after the data path.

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
Real rekeys come every 120 s per peer, so the default headroom of 16 slots
covers about 16 rekeys inside one grace period (milliseconds).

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
2. Even after `rcu_barrier()` returns, the C++ memory model gives no
   happens-before from the callbacks. liburcu 0.15.7 waits with
   `cmm_smp_mb(); uatomic_load(&barrier_count)`, a full fence *followed by*
   a relaxed load; an acquire edge needs the fence after the load. TSan
   reports this, and on a weakly ordered CPU (AArch64) the loads `free()`
   makes could in principle be satisfied before the count is observed.
   `SessionTable::wait_until_reclaimed()` adds its own edge: each reclaim
   callback's last access to the table is a release increment of
   `reclaimed_`, and the waiter acquires it until it equals `retired_`. The
   destructor, the tests that inspect freed slab memory, and the benchmark
   use it.

The session tests did not show the race under TSan (timing); the
benchmark's teardown did, three reports per run. With the fix, three runs
are clean and the TSan preset passes 133 of 133. Reporting the barrier's
ordering upstream to liburcu is a candidate for the owner, like the
alignment report in decision 0002.
