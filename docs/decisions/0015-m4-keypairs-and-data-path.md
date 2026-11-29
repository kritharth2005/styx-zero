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
