# Styx architecture

For a systems engineer new to the repository. This document describes what
exists and what is planned. Every non-obvious claim names its source:
**F1 §n** is a section of `docs/features/01-wire-protocol-and-sessions.md`,
**D00nn** is `docs/decisions/00nn-*.md`, and **CF-n** is an item in
`docs/features/carry-forward.md`. Anything not built yet is marked
*planned*, with the feature that owns it (numbering from [`ENGINEERING.md`](ENGINEERING.md#roadmap)).

Features 1 and 2 are done. Feature 1 is the protocol library
(`styx::crypto`, `styx::proto`, `styx::session`) with its tests, fuzzers,
benchmark and interop harness; this document describes it in depth.
Feature 2 added the `styx-engine` daemon around it: worker, handshake and
control threads, rings, a timer wheel, a buffer pool, receive steering,
crash-only startup and liveness checking, with interim plain TUN and UDP
I/O and a config file. Its design is in
[`docs/features/02-engine-runtime-skeleton.md`](features/02-engine-runtime-skeleton.md)
and decisions D0019 to D0029; it is summarised here only where it replaces
something this document marked *planned*. The `styx` client and the
control socket do not exist yet.

---

## 1. What Styx is

| Part | Role | Status |
|---|---|---|
| `styx-engine` | Privileged daemon. It owns everything that touches packets, keys and the network: TUN device, UDP socket, handshake, encryption, routing, firewall kill switch (`docs/ENGINEERING.md`). | Built: library (feature 1) and daemon with interim I/O and config file (feature 2) |
| `styx` | Unprivileged CLI. It never handles packets or session keys (`docs/ENGINEERING.md`). | *planned*, feature 9 (control socket) |
| Unix domain socket | The only channel between the two. Invariant 10: nothing on the data path blocks on the control path, and nothing on the control path blocks on a slow client. | *planned*, feature 9 |

**Goals, in order** ([`ENGINEERING.md`](ENGINEERING.md#priorities)):

1. **Reliability.** The tunnel must not fail silently, drop traffic on a
   rekey, or lock the user out.
2. **Speed.** An HPC-grade data plane. Allocations, atomics, cache misses,
   syscalls and branches on the hot path each need a reason.

**WireGuard wire compatibility.** Styx protocol v1 is byte-for-byte the
WireGuard protocol: the same four messages, the same Noise IKpsk2 handshake,
KDF and cookie mechanism (F1 A1). This buys three things:

- **The security argument is someone else's proof.** WireGuard's handshake
  has a machine-checked proof (Lipp, Blanchet, Bhargavan, EuroS&P 2019),
  and any deviation would be unproven (F1 A1).
- **Independent oracles.** wireguard-go and the Linux kernel module check
  Styx's bytes (D0007, D0016).
- **Stock clients can connect.** A peer that speaks WireGuard can talk to
  a Styx engine. That includes the stock WireGuard apps, such as the iPhone
  app. Kernel WireGuard and wireguard-go are tested today, with Styx as both
  initiator and responder (D0016). No mobile client is tested yet.

Styx-specific behaviour sits above the wire. The one Styx rule in feature 1
needs no wire change: timestamps that never go backwards (F1 §2.3). Any
future wire change goes through the versioning seam (F1 §1.6): new header
values **and** a new prologue string. Negotiation is explicitly not
implemented.

Scope assumptions: Linux only, on x86-64 and AArch64. An i386 build exists
only to catch integer-width bugs (F1 A3, D0003). The engine is multi-peer,
and a client is the one-peer case (F1 A2).

---

## 2. System diagram

Boxes marked *planned* do not exist yet. Feature 2 built the control,
handshake and worker threads and plain TUN and UDP I/O; feature 4 replaces
that I/O with offloads and batching, and feature 5 adds the parallel crypto
pipeline. `tests/netns/peer.cpp` is a second, test-only peer: one thread,
one `poll()` loop, a TUN device and a blocking UDP socket (D0016).

```mermaid
flowchart LR
  subgraph user["Unprivileged (user)"]
    CLI["styx CLI<br/>(planned, F9)"]
  end
  subgraph engine["styx-engine: privileged"]
    CTL["control thread<br/>(F2; commands planned, F9)"]
    HS["handshake thread<br/>HandshakeEngine<br/>(own queue, invariant 5)"]
    subgraph dp["worker threads (F2; pipeline planned, F5)"]
      TX["encrypt()<br/>batch, counter block"]
      RXD["decrypt()<br/>any thread"]
      RXC["commit()<br/>per-peer ordered stage"]
    end
    IDX[("IndexTable<br/>atomic u64 slots")]
    ST[("SessionTable<br/>1 slot word / peer")]
    SLAB[("mlocked, DONTDUMP<br/>SecretSlab + LockedArray")]
    RCU["liburcu urcu-memb<br/>call_rcu thread"]
  end
  TUN["TUN device<br/>(plain I/O, F2; offloads planned, F4)"]
  UDP["UDP sockets, SO_REUSEPORT steering<br/>(plain I/O, F2; GSO/GRO planned, F4)"]
  NET(("network<br/>untrusted"))

  CLI -- "Unix socket (planned, F9)" --> CTL
  CTL -. "540 s wipe" .-> ST

  TUN -- "tx: inner IP" --> TX
  TX -- "slot word (acquire)" --> ST
  TX -- "type 4" --> UDP
  UDP <--> NET

  UDP -- "rx: classify() header word" --> RXD
  UDP -- "types 1-3" --> HS
  RXD -- "receiver_index lookup" --> IDX
  RXD --> RXC
  RXC -- "replay set, promote next (CAS)" --> ST
  RXC -- "allowed-IP check, plaintext" --> TUN

  HS -- "install keypair (CAS), bind index" --> ST
  HS --> IDX
  HS -- "responses / cookie replies" --> UDP
  ST -- "retire: call_rcu" --> RCU
  RCU -- "zeroize, free slot" --> SLAB
  ST --- SLAB
```

**Trust boundaries.**

| Boundary | What crosses it | Control |
|---|---|---|
| Network → engine | Every datagram | Generated validators only (invariant 7, D0012). Handshake bytes go to their own queue and thread (invariant 5). |
| Decrypted plaintext → TUN | Authenticated inner packet | Still treated as untrusted: the inner IPv4/IPv6 validator, then allowed-IP on the **source** (D0015, F1 §6.1 step 12) |
| CLI → engine | Commands | *planned* (feature 9). The CLI never sees keys. |
| Engine memory → disk | Secrets | mlocked and `MADV_DONTDUMP`, zeroized on free (D0015) |

**Transmit** (F1 §5): one `RcuReadLock` and one `fetch_add(n, relaxed)` of
the send counter per batch; pad to `min(ALIGN(len,16), MTU)` (D0005);
encrypt in place. It returns "no usable keypair" unless the keypair is
`current`, younger than 180 s and the whole counter block is below
`REJECT_AFTER_MESSAGES`.

**Receive** (F1 §6.1): `decrypt()` (any thread) does length, index lookup,
age, a read-only replay pre-check and the AEAD. `commit()` (the peer's
ordered stage) does the authoritative replay set, promotion of `next`, the
endpoint candidate, the inner validator and allowed IPs.

---

## 3. Engine internals

### 3.1 Wire protocol and message parsing

- **Messages** (F1 §1): initiation 148 B, response 92 B, cookie reply 64 B,
  data ≥ 32 B. The receiver compares the **whole** 32-bit little-endian
  header word against 1–4, which enforces "upper three bytes zero" with no
  separate rule (D0012).
- **Validators** are generated by EverParse 3d from
  `src/styx/proto/Wire.3d` (capitalised because 3d requires it; D0012).
  There are seven entry points: `Header`, `Initiation`, `Response`,
  `CookieReply` and `Data` (D0012), plus `InnerIpv4` and `InnerIpv6` for the
  decrypted plaintext (D0015). Exact lengths come from the
  `--complete_wrappers` wrappers, which reject trailing bytes.
- **Views** (`styx/proto/messages.hpp`) can be built only by `parse()`. They
  read fixed offsets with explicit little-endian loads and never cast a
  struct over the buffer. The generated error callback is a no-op, because a
  bad packet is a normal drop and is never logged (D0012).
- **Toolchain:** EverParse v2026.11.13, built from source at fixed commits
  in Docker, with F\*, KaRaMeL, z3 5.3.0, opam and apt all pinned (D0009).
  Generated C is checked in. `MANIFEST` records the `Wire.3d` sha256, and
  ctest fails if the two drift apart (D0012).
- **Data length:** any length of 32 bytes or more is valid. An earlier draft
  of the spec required a multiple of 16. That would have dropped full-MTU
  packets from Styx itself and from both stock implementations (D0005).

### 3.2 Handshake (hand-written Noise IKpsk2; K1, D0007, D0014)

Noise\* was the first choice, and it failed check K1. Its generated C uses
15 HACL\* symbols that the vendored HACL\* no longer has. It also calls the
x86-only BMI2/ADX Curve25519 directly, which would not link on AArch64 or
i386 and would fault on CPUs without ADX (D0007). The handshake is about 300
lines of hand-written C++ in `session/noise.cpp`, built on the HACL\*
wrappers and following F1 §2.2.

| File | Role (D0014) |
|---|---|
| `noise.{hpp,cpp}` | Message computations: create/consume initiation and response |
| `handshake.{hpp,cpp}` | `HandshakeEngine`: the responder pipeline, the initiator side and cookie replies. Owned by the handshake thread and not thread-safe |
| `cookie.{hpp,cpp}` | mac1/mac2, cookie secret R rotated every 120 s, cookie kept for 115 s at the initiator |
| `tai64n.{hpp,cpp}` | TAI64N with base 2^62 + 10 and rounding to 2^24 ns (D0006); the Styx monotonic rule |
| `random.{hpp,cpp}` | `RandomSource` (`getrandom(2)` in production, queued bytes in tests) |

The library never reads a clock. Every time-dependent call takes `MonoTime`
or `WallTime` (F1 §7). The handshake keeps the keys in locked memory:
`Outcome` returns a `Keypair*` into the slab, not key bytes (D0015).

### 3.3 Crypto layer (D0001, D0008, D0010, D0013)

| Primitive | Implementation |
|---|---|
| X25519 | EverCrypt: Vale `Curve25519_64` if BMI2 **and** ADX, else portable `_51`. An all-zero result is rejected |
| ChaCha20-Poly1305 | EverCrypt dispatch: `Simd256` (AVX2), `Simd128` (AVX / NEON), scalar. In place; a failed decrypt leaves the buffer unchanged |
| BLAKE2s, keyed MAC | HACL\* |
| HMAC-BLAKE2s | HACL\*'s verified `Hacl_HMAC_compute_blake2s_32` rather than a hand-built one (D0010) |
| KDF1..3 | Built on HMAC (F1 §2.1) |
| XChaCha20-Poly1305 | **HChaCha20 hand-written** (about 30 lines) plus HACL\* ChaCha20-Poly1305. The pinned HACL\* has no HChaCha20 (K2, D0008). It is the only unverified crypto primitive, is used only for cookie replies, and is tested against draft-irtf-cfrg-xchacha-03 |

- HACL\* is vendored from upstream `hacl-star` `dist/gcc-compatible` at
  `504c2987`. `hacl-packages` was not used because its code is two years
  older. A small hand-maintained CMake file replaces `configure` (D0001).
- **Dispatch is initialised before `main`** by `[[gnu::constructor]]`.
  Forgetting it fails silently onto the slowest path, so a test checks the
  flags in a fresh process (D0010).
- **The AVX2 ceiling.** HACL\* at this commit has **no AVX-512**
  ChaCha20-Poly1305. `Simd256` handles 8 blocks per pass, and an AVX-512
  path would handle 16 and use `vprold` rotates. The owner accepted AVX2 as
  the top x86-64 path and will revisit it in feature 5 with measured numbers
  (D0001). Measured baseline: 2.63 cycles/byte at 1420 B (D0015, §3.9 below).

### 3.4 Session and index table (D0015)

- **IndexTable** (`session/index_table.*`) is direct-mapped with no probing.
  The low bits of a random 32-bit index pick a slot, and each slot is one
  `std::atomic<u64>` packing index (32 bits), kind (2 bits: empty, reserved,
  handshake, keypair) and value (30 bits). `find` is **one acquire load and
  one compare**, with no lock, seqlock or retry. `allocate` draws until a
  slot CASes from empty to reserved. The table is sized at
  `bit_ceil(4 × max_live)`, so a draw is rejected with probability ≤ 1/4.
  After 200 rejections in a row the process aborts, because the RNG must be
  broken. Each peer has at most 5 live indices.
- It replaced an M3 linear scan that cost 8.9 µs per bogus message 2 at 10k
  peers (36×); `PipelineTest.UnknownIndexResponseCostsTheSameAt10kPeers`
  now holds the 10k/1 ratio under 1.5.
- **Install order:** write the keypair, then publish it in the slot word
  (release CAS), then bind it in the index table. A packet can find a
  keypair by index only after it is in its slot.

### 3.5 mlocked secret slab and secret lifetime (D0010, D0015)

- `Secret<N>` stores its bytes inline, cannot be copied, and is zeroized
  through `Lib_Memzero0_memzero0` (`explicit_bzero`) on destruction, `wipe()`
  and move-from. Functions that produce secrets write into caller-owned
  out-parameters, so no copy is left in a temporary (D0010).
- `LockedRegion`: `mmap`, then `MADV_DONTDUMP`, then `mlock` **as a raw
  syscall**. The sanitizer runtimes intercept libc `mlock()` as a no-op that
  returns 0, which would have silently produced unlocked memory in ASan
  builds. There is **no fallback** to unlocked memory, and the error names
  the whole startup budget (D0015).
- `SecretSlab`/`ObjectSlab<T>`: fixed slots of whole 64 B lines. The free
  list is a Treiber stack with a 32-bit ABA tag, and `release` zeroizes the
  slot. Sizing is `4 × peers + max(16, peers/8)` keypairs at 1,280 B each
  (D0015, owner decision on retirement headroom).
- Engine secrets live in `LockedArray`s: the static key, PSKs, the
  precomputed static-static DH, the cookie secret, pending ephemerals and
  per-handshake scratch. A scratch guard wipes intermediates on **every**
  return path (D0014, D0015). HACL\*'s own stack locals are out of reach;
  that limit is acknowledged in D0014.
- Budget: 36,864 B for 1 peer, about 5.6 MB for 1,000 and about 55.9 MB for
  10,000. The common 8 MiB `RLIMIT_MEMLOCK` holds 1,498 peers without
  `CAP_IPC_LOCK` (D0015).

### 3.6 Replay window (F1 §6.2, D0015)

RFC 6479: a ring of 128 `u64` words, an 8128-counter window, no bit
shifting. The algorithm is wireguard-go's `replay.Filter`, and the tests
port its 34 numbered and 6 bulk cases (which themselves come from the Linux
self-test). The words are `std::atomic<u64>` with relaxed access. That
compiles to a plain `mov`/`ldr`, and it makes the cross-thread pre-check
(step 5) race-free. Only `commit()` writes, and only after the AEAD has
verified the packet (invariant 3).

### 3.7 RCU and one-CAS slots (liburcu; D0002, D0015)

- `previous`, `current` and `next` are three 21-bit slab slot numbers packed
  into **one `std::atomic<u64>` per peer**. Every F1 §4.2 transition is one
  CAS:

  | Transition | Thread | CAS |
  |---|---|---|
  | initiator completes | handshake | (p,c,n) → (c,new,n), retire p |
  | responder completes | handshake | (p,c,n) → (p,c,new), retire n |
  | first authenticated packet under `next` | ordered rx stage | (p,c,k) → (c,k,∅), retire p |
  | 540 s without a handshake | control | exchange with (∅,∅,∅) |

  Neither the handshake thread nor the receive stage ever waits for the
  other (invariant 10). A per-peer lock would stall the data path whenever
  the lock holder was descheduled.
- Readers take `RcuReadLock` once **per batch** (`session/rcu.hpp`). The
  read lock is an out-of-line call, because Styx does not define
  `_LGPL_SOURCE`. Whoever's CAS removes a keypair retires it: unbind its
  index, then `call_rcu`. The callback runs `~Keypair` and the slab
  zeroizes the slot. **Keys are zeroed only after the grace period**
  (invariant 6, F1 §4.3).
- liburcu 0.15.7 carries one local alignment patch and is built with
  `--enable-compiler-atomic-builtins`, so TSan checks the atomics release
  runs (D0002, D0004).
- **The teardown gap:** `rcu_barrier()` gives no acquire edge to the caller
  in the C++ model on x86, and TSan reports it on every architecture.
  `SessionTable::wait_until_reclaimed()` adds its own release/acquire
  counter (D0015, `docs/upstream/liburcu-rcu-barrier-ordering.md`).

### 3.8 Timers and rekey limits (F1 §7, D0006)

| Constant | Value | Enforced by |
|---|---|---|
| REKEY_AFTER_MESSAGES / TIME | 2^60 / 120 s | the library raises a `rekey_wanted` flag |
| REJECT_AFTER_MESSAGES | 2^64 − 2^13 − 1 on every target (as wireguard-go; the kernel's value depends on word size) | send refuses the counter block; receive drops |
| REJECT_AFTER_TIME | 180 s | the keypair becomes unusable both ways |
| Receive-side rekey age | 165 s | `rekey_wanted` on receive |
| Wipe all keys | 540 s without a handshake | control-thread exchange |
| REKEY_TIMEOUT, KEEPALIVE, REKEY_ATTEMPT | 5 s (+≤333 ms jitter), 10 s, 90 s | exported only |

The library reports; it does not act. Acting on `rekey_wanted`,
`needs_confirmation` and endpoint candidates is *planned* for feature 3. A
test-only stand-in in the netns harness covers it today (D0016).
Counter-wrap analysis: reaching 2^64 − 2^13 takes about 5,800 years at
100 Mpps (D0015).

### 3.9 Rate limiting under load (F1 §3, D0014)

The responder pipeline runs the cheapest checks first: exact length, then
mac1 (constant time), then *under load* mac2 or a cookie reply, then *under
load* the token bucket, then the DH. Five tests pin this order, each with
a negative control (D0014).

- **The bucket applies only under load** (owner decision, as in WireGuard).
  Applied always, 100 clients behind one CGNAT address would get about 5
  handshakes through after an outage (D0014).
- The default is 20 per second with a burst of 5, keyed on the IPv4 address
  or the **IPv6 /64**. The table is a set-associative 1024×4 with a keyed
  BLAKE2s set index, so an attacker cannot aim at a victim's set. Eviction
  lets a victim through at most one extra burst (D0014).
- Cookie replies are not rate-limited: 64 B out for 148 B in, so no
  amplification (D0014).
- Who decides "under load" is *planned*: the queue that measures it is owned
  by feature 2/4. The library takes a flag (F1 §3).

**Measured baseline** (D0015; i7-12700H P-core, GCC 16.2.1 `-O3`, median
cycles over 31 reps):

| Case | Cycles | Cycles/byte | Overhead over the bare AEAD |
|---|---|---|---|
| rx/64 | 1,837 | 28.7 | 175 |
| rx/1420 | 3,939 | 2.77 | 203 |
| tx/batch64 (1420 B) | 3,740 | 2.63 | 4 |
| handshake/full (both sides, one core) | 847,251 | — | — |

The whole Styx receive path costs about 200 cycles; the rest is the AEAD.
The responder side handles about 9,000 handshakes per second per core.
Multiple senders sharing one keypair reach 0.97, 1.84, 2.97 and 2.76 Mpps
at 1, 2, 4 and 8 threads; the drop at 8 threads comes from the E-cores, not
from the shared counter (D0015).

---

## 4. Where the complexity is

| Area | Why it's hard | How we contain it | How it's tested |
|---|---|---|---|
| Concurrency / RCU | Slots change on two threads; keys must outlive every reader; `rcu_barrier` lacks an acquire edge | One CAS per transition on a packed word; one-load index lookup; zeroize only in the `call_rcu` callback; own release/acquire counter at teardown (D0015) | `SessionsTest.ReclamationStress`, `RetiredKeypairMemoryIsZeroAfterReclamation`, the TSan preset, `ReconnectTest.MassReconnect…` (288 installs inside one grace period) |
| Secret handling | Copies in temporaries, stack, core dumps, swap; libc `mlock` intercepted by sanitizers | `Secret<N>` non-copyable with out-parameters; `LockedRegion` with raw `mlock`, `DONTDUMP`, no fallback; scratch guard on every exit (D0010, D0014, D0015) | `MemlockTest.*` reads `/proc/self/smaps` for `lo`/`dd`; seven zeroization tests; low-limit death test |
| Constant-time code | Compilers turn compare loops into early exits | `ct_equal`: XOR/OR with `asm volatile` per iteration, disassembly checked on GCC 16 and Clang 19; AEAD tags compared inside HACL\* by branch-free masks (D0014) | `tests/crypto/ct_test.cpp`; disassembly review recorded in D0014 (not automated) |
| Parsing untrusted input | Every byte from the network, plus decrypted plaintext | EverParse validators only (invariant 7); views built only by `parse()`; `MANIFEST` drift check (D0012, D0015) | Every length 0–400, every reserved byte; 7 wire fuzz targets with exact oracles |
| Timestamp and counter edges | Wall clock steps back; 2^24 ns carry past 1 s; TAI64N base +10; counter limit differs by word size; 64-bit counters on i386 | Monotonic Styx rule with carry to the next second; base 2^62+10; one `REJECT_AFTER_MESSAGES` everywhere (D0006) | `tai64n_test`, `clock-back.styx` netns case, counter 2^32+5 on i386 (D0015) |
| Interop | Byte-exact compatibility with two stock implementations that differ from each other (cookie port endianness, kernel's counter limit) | Follow the kernel where they differ; three oracles: Python reference, wireguard-go, a real kernel transcript (D0007, D0016) | `xcheck` CI job; 17 netns cases; `check_transcript.py` |

---

## 5. Verification and testing

| Layer | What | Source |
|---|---|---|
| Golden vectors | `tests/vectors/*.json` from `tools/refimpl/`, a Python reference written **from the spec only**, sharing no code with the C++. Never edited to pass a test. | F1 §9 M1, `docs/ENGINEERING.md` |
| Unit and property tests | `tests/{core,crypto,proto,session}`: RFC 7748/8439/7693 and XChaCha known answers, every F1 §4.2 row, nonce uniqueness across rekeys, padding at every length 0–MTU, and the Robben–Vanhoef bug-class list (F1 §10.3) | D0010, D0015 |
| Fuzzing | **10 libFuzzer targets** in three files (the brief said five; this is the actual count): `fuzz_wire_{classify,initiation,response,cookie_reply,data,inner}`, `fuzz_handshake_{responder,initiator_response,cookie_reply}`, `fuzz_data_receive`. Seeds are the golden messages. The handshake targets recompute mac1 so mutations get past step 2. One CPU-hour each on the three handshake targets, no findings. | `fuzz/CMakeLists.txt`, D0012, D0014 |
| wireguard-go cross-check | `tools/xcheck/`: pinned wireguard-go `b3bc704e` with three one-line injections (`newPrivateKey`, `randUint32`, `tai64n.Now`). It must reproduce every handshake vector byte for byte. Four mutation controls. | D0007 |
| netns interop | `tests/netns/`: 16 cases (8 scenarios × kernel, wireguard-go) plus the kernel transcript case. Covers basic/full-MTU, simultaneous initiation, the cookie path in both directions, the clock stepped back, and zero-loss rekey across 120 s (≈1.98 M packets per direction, 0 lost). Flakes are investigated, never retried. | D0016 |
| Kernel transcript | A real kernel message 2 and its data packets, checked byte for byte by the Python reference | D0016 (§10.1) |
| Sanitizers | `asan` (ASan + UBSan, non-recoverable; one scoped liburcu alignment exemption, enforced by a canary), `tsan`. Both build RelWithDebInfo. | D0002, D0003 |
| clang-tidy | Pass 1 over the `fuzz` build's compile database (the superset). Pass 2 re-lints every file naming `STYX_NETNS_TEST_HOOKS` with that macro defined, and fails if none does. | D0003, D0016 |
| Benchmark | `bench/styx_bench`; a smoke run in every preset fails on any hot-path allocation | D0015 |

**CI matrix** (`.github/workflows/ci.yml`):

| Job | Toolchain |
|---|---|
| presets: debug, release, asan, tsan | GCC 13 and Clang 19 (the floor: Clang 18 + libstdc++ 14 has no `std::expected`, D0011) |
| i386 | GCC 13 `-m32`; checks that the binaries are ELF 32-bit |
| fuzz | Clang 19, libFuzzer |
| clang-tidy, clang-format | 19 |
| xcheck | Go 1.27.4, pinned by sha256 |
| netns | privileged; loads `wireguard` and `sch_netem` |

The same jobs run locally in an Ubuntu 24.04 container with
`tools/ci/run-local.sh` (D0003). Feature 2 adds the release-audit, slow
netns and slow fuzz jobs (D0019, D0024, D0025).

---

## 6. Inspirations and prior art

| Source | What we took | What we changed or rejected | Status |
|---|---|---|---|
| WireGuard protocol (Donenfeld) | Wire format, IKpsk2 handshake, KDF, constants, slot model, cookie/mac2 DoS design, timer constants | Timestamps strictly increase even if the wall clock steps back (F1 §2.3); rate limit keyed on IPv6 /64 (D0014); one `REJECT_AFTER_MESSAGES` on all word sizes (D0006) | adapted |
| Linux kernel WireGuard | Interop oracle; TAI64N rounding and base (`noise.c`); padding rule (`send.c`); cookie port big-endian | — | adopted (oracle) |
| wireguard-go | Interop and vector oracle (xcheck); `replay.Filter` algorithm and tests | Cookie input port endianness differs from it; we follow the kernel (D0007) | adopted |
| Lipp, Blanchet, Bhargavan (EuroS&P 2019) | The reason for byte-for-byte compatibility: a proven handshake | — | adopted |
| Noise Protocol Framework | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` construction | Written by hand, not generated | adopted |
| Noise\* (Ho et al., S&P 2022) | — | Rejected at K1: stale HACL\* symbols, hard-wired x86 ADX path (D0007) | rejected |
| HACL\* / EverCrypt (Project Everest) | Verified X25519, ChaCha20-Poly1305, BLAKE2s, HMAC; runtime CPU dispatch | Upstream dist vendored, not `hacl-packages`; own CMake; no AVX-512 accepted for now (D0001) | adopted |
| EverParse 3d (Project Everest) | Verified validators for all wire and inner-packet formats | Built from source at pinned commits; Low\* API, 3d only (D0009) | adopted |
| IETF CFRG XChaCha draft | HChaCha20 construction and vectors | Hand-written HChaCha20, the one unverified primitive (D0008) | adapted |
| liburcu / Linux RCU | `urcu-memb` read side, `call_rcu` reclamation | Local alignment patch; own acquire edge after `rcu_barrier`; two upstream drafts (D0002, D0015) | adapted |
| RFC 6479 | Replay window without bit shifting | Relaxed atomic words so the pre-check is race-free (D0015) | adopted |
| Treiber stack | Lock-free slab free list | 32-bit ABA version tag; zeroize on release (D0015) | adapted |
| D. J. Bernstein, libtai | TAI64N base 2^62 + 10 | — | adopted |
| Robben and Vanhoef (2026) | List of shipped bug classes, one test each (F1 §10.3) | — | adopted |
| Hoefler and Belli (SC 2015) | Benchmark method: median, IQR, stated machine state | — | adopted |
| Cloudflare WARP | DPLPMTUD (RFC 8899) for path MTU | Deferred to the MTU/path feature (feature 6) as a negotiated Styx-to-Styx extension, so that plain WireGuard peers are unaffected. **No decision record or carry-forward item exists yet**, and F1 §1.6 currently forbids negotiation, so feature 6's document must design it through the versioning seam. | planned (feature 6) |

---

## 7. Key decisions

| # | Decision |
|---|---|
| 0001 | K4: vendor upstream HACL\* `dist/gcc-compatible`; EverCrypt dispatch; AVX-512 gap accepted until feature 5 |
| 0002 | liburcu 0.15.7 vendored with an alignment patch and a scoped UBSan exemption |
| 0003 | M0 build and CI choices: i386 preset, sanitizer layout, `STYX_ASSERT`, lint, local CI |
| 0004 | Clang floor 17 → 18 (`__has_builtin` bug with atomic builtins) |
| 0005 | Data packets are valid at any length ≥ 32; pad to `min(ALIGN(len,16), MTU)` |
| 0006 | K3: 2^24 ns timestamp rounding, TAI64N base 2^62 + 10, keep `REJECT_AFTER_MESSAGES` |
| 0007 | K1: Noise\* rejected; hand-written handshake; wireguard-go cross-check |
| 0008 | K2: XChaCha20-Poly1305 = hand-written HChaCha20 + HACL\* AEAD |
| 0009 | EverParse 3d toolchain built from pinned commits in Docker |
| 0010 | M2 crypto wrappers: verified HMAC, pre-`main` dispatch init, in-place AEAD, `Secret<N>` |
| 0011 | Clang floor 18 → 19 (`std::expected` with libstdc++ 14) |
| 0012 | M2 message validators from `Wire.3d`, exact-length wrappers, fuzz oracles |
| 0013 | Release builds use `--gc-sections` |
| 0014 | M3 handshake, cookies, responder pipeline order, rate limit only under load, IPv6 /64 |
| 0015 | M4 index table, mlocked slab, one-CAS slots, replay window, benchmark baseline |
| 0016 | M5 netns interop, kernel transcript, test-hook confinement, no-retry rule |
| 0017–0029 | Feature 2: rekey loss window, HACL\* init, engine shell and release audit, rings and buffer pool, clock and timer wheel, reuseport steering, multi-queue TUN, threads, crash-only startup and liveness, baselines and per-packet budget, socket-drop counting |

---

## 8. Roadmap

From [`ENGINEERING.md`](ENGINEERING.md#roadmap). A feature gets a document when its turn comes.

| # | Feature | Status |
|---|---|---|
| 1 | Wire protocol and cryptographic sessions | done |
| 2 | Engine runtime skeleton (threads, timer wheel, buffer pool, crash-only startup) | done; closed CF-1..3 (D0019) |
| 3 | Peer lifecycle and timers (connect, rekey, retry, keepalive, roaming) | in progress |
| 4 | Data-plane I/O (TUN offloads, UDP GSO/GRO, batching, backpressure) | designed; holds CF-4..6 |
| 5 | Parallel crypto pipeline and peer index | not designed; revisits AVX-512 (D0001) and owns the ordered rx stage (D0015) |
| 6 | MTU and path MTU discovery | not designed; DPLPMTUD extension planned (§6) |
| 7 | Kill switch, routing and DNS | not designed |
| 8 | Desired state, persistence and recovery | not designed; may persist the timestamp `last_sent` (F1 §2.3) |
| 9 | Engine side of the control socket | not designed; re-checks CF-1..3 |
| 10 | Observability and benchmark harness | not designed; owns drop counters (D0012) |

---

## 9. Known limits and open questions

**Carried forward:** CF-1..3 were closed by feature 2 (D0019) and are
re-checked in feature 9. CF-4..6 belong to feature 4; see
[`docs/features/carry-forward.md`](features/carry-forward.md).

**Upstream reports** (drafts, not filed yet):

| Draft | Issue |
|---|---|
| `docs/upstream/liburcu-call-rcu-data-alignment.md` | `call_rcu_data` allocated with `malloc` despite 128 B alignment (D0002) |
| `docs/upstream/liburcu-rcu-barrier-ordering.md` | `rcu_barrier()` lacks an acquire edge (D0015) |

**Limits and open questions:**

- **Crypto gaps:** no AVX-512 path (D0001, feature 5); HChaCha20 is
  unverified (D0008); HACL\*'s own stack locals are not all zeroized, and
  constant-time behaviour was checked once by disassembly, not continuously
  (D0014).
- **UBSan exemption** in three liburcu functions matches by function, so a
  new report inside them would be hidden. It must be re-verified on every
  liburcu bump (D0002). The `membarrier(2)` fallback policy is open (D0002).
- **Memlock:** above 1,498 peers the engine needs `CAP_IPC_LOCK` or a
  higher `LimitMEMLOCK` (D0015).
- **Interop coverage:** kernel WireGuard cannot be pinned (7.2.14 locally);
  zero-loss rekey is shown at half a calibrated rate, not at saturation.
  Locally the rule is strict (no loss anywhere). In CI it is only "no worse
  around the switch than elsewhere" plus zero keypair-caused drops
  (`STYX_REKEY_STRICT`; D0016, D0017). Mobile WireGuard apps are compatible
  by construction (F1 A1) but untested.
- **Path MTU extension:** no decision record yet, and F1 §1.6 forbids
  negotiation in v1 (§6 above).
