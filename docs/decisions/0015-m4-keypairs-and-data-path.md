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
