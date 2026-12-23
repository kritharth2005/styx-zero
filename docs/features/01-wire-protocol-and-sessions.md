# Feature 1: Wire Protocol and Cryptographic Sessions

**Status:** ready to implement.
**Read first:** [`docs/ENGINEERING.md`](../ENGINEERING.md).
**Delivers:** a C++ library, `styx_proto`, that builds and parses every message on the wire, runs the handshake, holds session keys, encrypts and decrypts data packets, and enforces replay protection. Plus the test tooling that proves it is correct.
**Does not deliver:** the TUN device, the production UDP I/O, threads and scheduling, timers, routing, the kill switch, or the control socket. Those are later features. This library is called by them.

---

## 0. Assumptions and checks

**Assumptions** are defaults the owner has not confirmed yet. Build on them, but keep them local so they are cheap to change.

- **A1. Styx protocol v1 is byte-for-byte the WireGuard protocol.** Same handshake, same four message types, same key derivation, same cookie mechanism. Reasons: WireGuard's handshake has a published machine-checked proof (Lipp, Blanchet, Bhargavan, *A Mechanised Cryptographic Proof of the WireGuard VPN Protocol*, EuroS&P 2019), and any deviation is unproven; and stock WireGuard (the Linux kernel module and wireguard-go) becomes an independent implementation to test against. Styx-specific behaviour lives above the wire. If A1 changes, §1.5 (versioning) is where a new format would go; nothing else in the library should hard-code the assumption beyond the constants in `styx/proto/constants.hpp`.
- **A2. The engine is multi-peer.** A client is the one-peer case. The protocol is symmetric (either side can start a rekey), so the index table, cookies and rate limiting are needed by a client anyway. Do not add client-only shortcuts.
- **A3. Linux only, x86-64 and AArch64.** A 32-bit build (i386 or armv7) is built and tested in CI only to catch integer-width bugs.

**Checks** must be done before code depends on them. Record each outcome in `docs/decisions/`.

- **K1. Noise\* fitness.** Noise\* (Ho, Protzenko, Bichhawat, Bhargavan, IEEE S&P 2022, ePrint 2022/607) generates verified C for Noise handshakes on top of HACL\*. Confirm that (a) code generated for `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` with the prologue in §2 produces messages byte-identical to the golden vectors, and (b) its API exposes the two transport keys after `Split()` so the data path can use them directly. If both hold, use it. If either fails, write the handshake by hand on HACL\* primitives (§2 is complete enough to do so, roughly 300 lines) and hold it to the same tests. Do this check in milestone M1; do not spend more than a few days on it.
- **K2. XChaCha20-Poly1305.** Check whether the pinned HACL\* release has it. If not, implement HChaCha20 (about 30 lines) and compose it with HACL\*'s ChaCha20-Poly1305, tested against the test vectors in the IETF CFRG XChaCha draft.
- **K3. Timestamp rounding.** Confirm against current Linux WireGuard source that initiation timestamps are rounded down to a multiple of 2^24 ns (`rounddown_pow_of_two(NSEC_PER_SEC / 50)`). Use whatever the source says.
- **K4. HACL\* packaging.** Pick the HACL\* distribution to vendor (for example the `hacl-packages` CMake distribution). Confirm it provides runtime CPU dispatch (EverCrypt or equivalent) for ChaCha20-Poly1305 (scalar, AVX2, AVX-512 / NEON) and X25519 (with an ADX/BMI2 path).

---

## 1. Messages on the wire

All integers are little-endian unless stated. `‖` is concatenation. Handshake messages have exact lengths; any other length is dropped before anything else happens.

### 1.1 Header word

Every message starts with a 32-bit little-endian word. The low byte is the message type; the upper three bytes must be zero. Receivers compare the **whole word** against 1, 2, 3 or 4. Anything else is dropped silently and counted, never answered.

### 1.2 Type 1: handshake initiation, exactly 148 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | header = 1 |
| 4 | 4 | sender_index: initiator's new random local index |
| 8 | 32 | unencrypted_ephemeral |
| 40 | 48 | encrypted_static (32 + 16-byte tag) |
| 88 | 28 | encrypted_timestamp (12-byte TAI64N + 16-byte tag) |
| 116 | 16 | mac1 = MAC(HASH("mac1----" ‖ S_responder_pub), bytes [0, 116)) |
| 132 | 16 | mac2 = MAC(cookie, bytes [0, 132)), or 16 zero bytes if no valid cookie |

### 1.3 Type 2: handshake response, exactly 92 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | header = 2 |
| 4 | 4 | sender_index: responder's new random local index |
| 8 | 4 | receiver_index: the initiator's sender_index |
| 12 | 32 | unencrypted_ephemeral |
| 44 | 16 | encrypted_nothing (empty plaintext + tag) |
| 60 | 16 | mac1 = MAC(HASH("mac1----" ‖ S_initiator_pub), bytes [0, 60)) |
| 76 | 16 | mac2 = MAC(cookie, bytes [0, 76)) or zeros |

### 1.4 Type 3: cookie reply, exactly 64 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | header = 3 |
| 4 | 4 | receiver_index: the sender_index of the message being answered |
| 8 | 24 | nonce, random |
| 32 | 32 | encrypted_cookie = XAEAD(key = HASH("cookie--" ‖ S_cookie_sender_pub), nonce, plaintext = cookie (16 bytes), AD = mac1 of the message being answered) |

### 1.5 Type 4: transport data, at least 32 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | header = 4 |
| 4 | 4 | receiver_index: the receiving side's local index for this keypair |
| 8 | 8 | counter |
| 16 | n + 16 (n ≥ 0) | AEAD(send_key, nonce = 4 zero bytes ‖ counter as u64 LE, plaintext = pad16(inner packet), AD = empty) |

- A zero-length plaintext is a **keepalive** (32 bytes on the wire).
- `pad16` appends zero bytes so the plaintext length is `min(ALIGN(len, 16), MTU)`: up to the next multiple of 16, but never past the tunnel MTU (the caller passes the MTU). The plaintext length is therefore not always a multiple of 16 (a full-MTU packet with an MTU of 1420 is not padded at all), so receivers must not require it. See `docs/decisions/0005-data-packet-length.md`. The receiver recovers the real length from the inner IPv4 or IPv6 header and discards the padding. A plaintext whose IP header length is inconsistent with the decrypted length is dropped.
- Overhead: 32 bytes plus 0 to 15 bytes of padding, plus outer UDP and IP headers.

### 1.6 Versioning

- v1 is header values 1 to 4 with the construction and identifier strings in §2.
- A future version would use different header values (for example 0x11 to 0x14) **and** a different construction or prologue string. Because the prologue is hashed into the transcript, a message relabelled from one version to another fails authentication.
- Do not implement negotiation now. Put the header values and strings in `constants.hpp` behind a `ProtocolVersion` enum with one member, so a second version is an addition, not a rewrite.

---

## 2. Cryptography

### 2.1 Primitives

| Name | Definition | Source |
|---|---|---|
| DH(priv, pub) | X25519. A result of 32 zero bytes is an error (reject the message) | HACL\* |
| AEAD(key, counter, plaintext, ad) | ChaCha20-Poly1305 (RFC 8439), nonce = 4 zero bytes ‖ u64 LE counter | HACL\* with CPU dispatch |
| XAEAD(key, nonce24, plaintext, ad) | XChaCha20-Poly1305 | see K2 |
| HASH(x) | BLAKE2s, 32-byte output | HACL\* |
| MAC(key, x) | **keyed** BLAKE2s, 16-byte output | HACL\* |
| HMAC(key, x) | **HMAC** (RFC 2104) over BLAKE2s, 32-byte output | HACL\*, or built on HASH |
| KDF_n(key, input) | τ0 = HMAC(key, input); τ1 = HMAC(τ0, 0x01); τi = HMAC(τ0, τ(i−1) ‖ i) for i = 2..n; returns τ1..τn | — |

MAC and HMAC are different constructions over the same hash. Using one where the other belongs still produces a handshake that works against itself. Only the golden vectors catch it.

### 2.2 Handshake

```
CONSTRUCTION = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
PSK          = per-peer 32-byte pre-shared key, or 32 zero bytes if unset
```

Initiator creates message 1 (C = chaining key, H = transcript hash, S = static, E = ephemeral):

```
C = HASH(CONSTRUCTION)
H = HASH(C ‖ IDENTIFIER)
H = HASH(H ‖ S_r_pub)
E_i = new X25519 keypair
C = KDF1(C, E_i_pub);                    msg.unencrypted_ephemeral = E_i_pub
H = HASH(H ‖ E_i_pub)
(C, k) = KDF2(C, DH(E_i_priv, S_r_pub))
msg.encrypted_static = AEAD(k, 0, S_i_pub, H)
H = HASH(H ‖ msg.encrypted_static)
(C, k) = KDF2(C, DH(S_i_priv, S_r_pub))  // static per peer pair: precompute at peer add
msg.encrypted_timestamp = AEAD(k, 0, TAI64N(), H)
H = HASH(H ‖ msg.encrypted_timestamp)
msg.sender_index = new random local index
msg.mac1, msg.mac2 as in §1.2
```

Responder consumes message 1 by running the same steps (with its own keys in the mirrored positions), then creates message 2:

```
E_r = new X25519 keypair
C = KDF1(C, E_r_pub);                    msg.unencrypted_ephemeral = E_r_pub
H = HASH(H ‖ E_r_pub)
C = KDF1(C, DH(E_r_priv, E_i_pub))
C = KDF1(C, DH(E_r_priv, S_i_pub))
(C, τ, k) = KDF3(C, PSK)
H = HASH(H ‖ τ)
msg.encrypted_nothing = AEAD(k, 0, empty, H)
H = HASH(H ‖ msg.encrypted_nothing)
```

Transport keys, both sides, after message 2: `(T1, T2) = KDF2(C, empty)`. The initiator sends with T1 and receives with T2; the responder sends with T2 and receives with T1. Immediately afterwards, zero E_priv, C, H, every k, and τ.

### 2.3 TAI64N timestamp

12 bytes, big-endian: 8 bytes of `2^62 + 10 + seconds since the Unix epoch` (`0x400000000000000a + seconds`, as both stock implementations write it), then 4 bytes of nanoseconds, rounded down to a multiple of 2^24 ns. See `docs/decisions/0006-k3-timestamp-and-counter-limits.md`.

**Styx rule (no wire change):** the initiator sends `max(rounded_wall_clock, last_sent_for_this_peer + one rounding step)`, where one step adds 2^24 ns and, if that would reach one second, instead moves to the next whole second with zero nanoseconds (so the nanoseconds stay a multiple of 2^24 and below 10^9), so its timestamps strictly increase even if the wall clock steps backwards. A stock responder rejects any timestamp not newer than the last it accepted, so without this rule a client whose clock steps back cannot connect until the clock catches up. `last_sent` is kept in memory, and exposed through an accessor so a later feature can persist it. Count each time the wall clock is behind `last_sent`, so it can be reported.

### 2.4 Cookie

- The responder (either side can be one) keeps a 32-byte random secret `R`, rotated every 120 s.
- `cookie = MAC(R, source IP bytes ‖ source port as u16 big-endian)`. The port must be included.
- A side that receives a valid cookie reply stores the cookie for that peer for 120 s minus a 5 s safety margin, and uses it to compute mac2 on its next handshake message.

---

## 3. Responder pipeline (DoS defence)

The library exposes this as one call that takes the raw bytes, the source address and an "under load" flag, and returns a typed outcome (drop with a reason, send a cookie reply, or send a response and install a keypair). Steps run in this order, cheapest first:

| Step | Check | On failure |
|---|---|---|
| 1 | Exact length for the type | drop |
| 2 | mac1 valid (constant-time compare) | drop |
| 3 | If under load: mac2 valid for this source | build a cookie reply, drop the message |
| 4 | If under load: the per-source token bucket allows it (source = IPv4 address or IPv6 /64; see `docs/decisions/0014-m3-handshake.md`) | drop |
| 5 | Consume `e, es, s`; decrypt static (1 DH) | drop |
| 6 | Static key is a configured peer | drop |
| 7 | Consume `ss` (precomputed); decrypt timestamp | drop |
| 8 | Timestamp strictly greater than the greatest accepted from this peer | drop |
| 9 | No more than one accepted initiation per peer per 20 ms | drop |
| 10 | Build message 2 (2 DH), install the new keypair in the peer's `next` slot (§4) | — |

The initiator applies steps 1 to 3 to message 2, then looks up its pending handshake by `receiver_index`, then consumes it.

"Under load" is decided by the caller (a later feature owns the queue). The library only needs the flag. Default token bucket for step 4: 20 initiations per second per source with a burst of 5, configurable.

---

## 4. Keypairs and slots

### 4.1 Data model

```cpp
struct Keypair {
    // Immutable after install. Read by any thread.
    SecretKey32 send_key;
    SecretKey32 recv_key;
    u32         local_index;    // peers send this in receiver_index
    u32         remote_index;   // we send this in receiver_index
    MonoTime    created;
    bool        we_initiated;
    PeerId      peer;

    // Written by any sending thread.
    alignas(64) std::atomic<u64> send_counter;

    // Written only by the peer's ordered receive stage (one thread at a time).
    alignas(64) ReplayWindow replay;
    u64         max_counter_seen;
};

struct PeerSessions {          // per peer
    Keypair* previous;         // receive only
    Keypair* current;          // send and receive
    Keypair* next;             // responder only: receive; promoted on first packet
};
```

`local_index` values are random 32-bit numbers, unique among all live keypairs and pending handshakes. Allocate by drawing random values until one is free. The index table (index → keypair or pending handshake) is a read-mostly map; in this feature a simple implementation behind an interface is fine, as long as lookups are lock-free for readers (see §4.3). A later feature replaces the implementation, not the interface.

### 4.2 Slot transitions

| Event | Side that initiated | Side that responded |
|---|---|---|
| Handshake completes | `previous ← current`, `current ← new`; the old `previous` is retired | `next ← new`; any older `next` is retired |
| First authenticated data packet received under `next` | — | `previous ← current`, `current ← next`, `next ← null`; the old `previous` is retired |
| Keypair age ≥ 180 s | unusable for sending and receiving | same |
| 540 s with no new handshake | all slots retired | same |

- The responder never **sends** data under a keypair still in `next`. The initiator, if it has no data to send right after the handshake, sends a keepalive at once so the responder can confirm. (The decision to send is the caller's; the library exposes "needs confirmation keepalive" as a flag on the handshake result.)
- Simultaneous initiation needs no tie-break: each side completes the other's handshake as responder and its own as initiator, and the slots absorb both keypairs. Test it (§10.4).

### 4.3 Publication, reclamation and zeroization

- Slot pointers are published with release stores and read with acquire loads inside a read-side critical section of **liburcu** (`urcu-memb` flavour).
- Retiring a keypair removes it from its slot and from the index table, then defers the free with `call_rcu`.
- **Zero the key material inside the RCU callback, never at retire time.** A thread may still be encrypting with that keypair until the grace period ends; zeroing early would make it encrypt under an all-zero key.
- Zeroize with `explicit_bzero` (or HACL\*'s memzero), never `memset`.
- Keypairs and other secrets are allocated from a dedicated slab that is `mlock`ed and marked `MADV_DONTDUMP`. The slab is sized at startup from the configured peer count; when it is full, the handshake fails cleanly (no allocation on demand).

---

## 5. Sending

- Nonce = 4 zero bytes ‖ counter (u64 LE). Counters are `u64` on every target; `static_assert` it.
- **Counter blocks.** A sender reserves `n` counters with one `send_counter.fetch_add(n, std::memory_order_relaxed)` for a batch of `n` packets, then assigns them in order. The atomic cost is per batch, and several sending threads can share one keypair.
- A keypair is usable for sending only if it is `current`, younger than 180 s, and the whole reserved block is below `REJECT_AFTER_MESSAGES`. Otherwise the call returns "no usable keypair" and the caller queues the packet and asks for a handshake.
- The encrypt API takes a span of packets, not one packet, so CPU-dispatch and vector setup happen once per batch. Encryption is in place in a caller-provided buffer with 16 bytes of headroom for the header and 16 + 15 bytes of tailroom for the tag and padding.
- The send result reports "rekey wanted" when the next send counter is past `REKEY_AFTER_MESSAGES` (either side), or this side initiated the keypair and its age is over 120 s: WireGuard's `keep_key_fresh`, aligned in Feature 3 (decision 0031; the first version gated both on the initiator and used ≥). Acting on it belongs to the caller.

---

## 6. Receiving

### 6.1 Order of operations

```
1. Read the header word. Types 1–3: return "handshake message" to the caller.
   (The caller routes these to a separate queue and thread; they never go
   through the data path.)
2. Type 4: length ≥ 32, else drop.
3. Look up receiver_index → keypair (RCU read side). Miss: drop.
4. Keypair younger than 180 s. Else drop.
5. Replay pre-check, read-only: counter not below the window and its bit not
   set. Fail: drop without decrypting.
6. Decrypt in place. Fail: drop.
--- everything below runs in the peer's ordered receive stage ---
7. Replay check-and-set (authoritative). Fail: drop.
8. If the keypair is in `next`: promote it (§4.2).
9. Report "authenticated packet received" (for timers, a later feature).
10. If counter > max_counter_seen: update it, and report the source address as
    an endpoint candidate (the roaming rule).
11. Empty plaintext: keepalive, done.
12. Inner source IP must be inside the peer's allowed IPs. Else drop.
13. Return the plaintext for delivery to the TUN device.
```

Split the API at the dashed line: `decrypt()` for steps 2 to 6 (any thread) and `commit()` for steps 7 to 13 (the peer's ordered stage). Two packets with the same counter can both pass step 5 on different threads; only one may pass step 7. The window must never be touched before step 6 succeeds, so forged counters cannot advance it.

Allowed IPs: in this feature, a simple per-peer list of prefixes with a linear match is enough, behind an interface. A later feature replaces it with a shared trie.

### 6.2 Replay window

RFC 6479 ("IPsec Anti-Replay Algorithm without Bit Shifting"): a ring of 128 `u64` words, 8192 bits, giving an effective window of 8128 counters. Advancing clears whole words; nothing shifts. The window must handle reordering of several hundred packets, which parallel decryption and receive batching produce on fast links.

---

## 7. Constants

Put these in `styx/proto/constants.hpp`. Values come from WireGuard.

| Constant | Value | Used for |
|---|---|---|
| REKEY_AFTER_MESSAGES | 2^60 | "rekey wanted" on send |
| REJECT_AFTER_MESSAGES | 2^64 − 2^13 − 1 | keypair unusable |
| REKEY_AFTER_TIME | 120 s | "rekey wanted" on send (initiator of the keypair only) |
| REJECT_AFTER_TIME | 180 s | keypair unusable |
| REKEY_ATTEMPT_TIME | 90 s | exported for a later feature |
| REKEY_TIMEOUT | 5 s, jitter up to 333 ms | exported for a later feature |
| KEEPALIVE_TIMEOUT | 10 s | exported for a later feature |
| Receive-side rekey age | 165 s | "rekey wanted" on receive (initiator of the keypair only) |
| Cookie secret rotation | 120 s | §2.4 |
| Cookie lifetime at initiator | 115 s | §2.4 |
| Wipe all keys after | 540 s without a handshake | §4.2 |
| Initiation flood interval | 20 ms per peer | §3 step 9 |

The library never reads a clock itself. Every call that depends on time takes a `MonoTime now` argument (and the timestamp code takes a wall-clock value). That keeps tests deterministic and lets a later feature drive everything from one timer thread.

---

## 8. Repository layout for this feature

```
CMakeLists.txt, CMakePresets.json, .clang-format, .clang-tidy
src/styx/core/        types.hpp, assert.hpp (STYX_ASSERT), expected helpers
src/styx/crypto/      aead.hpp, x25519.hpp, blake2s.hpp, kdf.hpp, xaead.hpp,
                      secret.hpp (SecretKey32, mlocked slab, zeroize)
src/styx/crypto/generated/   HACL* (and Noise* if K1 passes), never hand-edited
src/styx/proto/       constants.hpp, wire.3d, messages.hpp (views over validated buffers)
src/styx/proto/generated/    EverParse output, never hand-edited
src/styx/session/     handshake.{hpp,cpp}, cookie.{hpp,cpp}, keypair.{hpp,cpp},
                      replay.hpp, tai64n.hpp, index_table.hpp, allowed_ips.hpp
third_party/          liburcu, googletest (each with VERSION)
tools/refimpl/        Python reference implementation and vector generator
tools/regen/          scripts to regenerate HACL*, Noise*, EverParse output
tests/                unit, property, vector and netns tests
tests/vectors/        golden vectors (hex, JSON)
fuzz/                 libFuzzer targets
docs/decisions/       one file per Check and per notable decision
```

### 8.1 EverParse description (sketch)

The real file is written in milestone M2; this shows the intent.

```
typedef struct _DataHeader (UINT32 len)
    where (len >= 32)
{
    UINT32 header { header == 4 };
    UINT32 receiver_index;
    UINT64 counter;
    UINT8  ciphertext[:byte-size (len - 16)];
} DataHeader;

typedef struct _Initiation {
    UINT32 header { header == 1 };
    UINT32 sender_index;
    UINT8  ephemeral[32];
    UINT8  encrypted_static[48];
    UINT8  encrypted_timestamp[28];
    UINT8  mac1[16];
    UINT8  mac2[16];
} Initiation;
```

Plus `Response` (92 bytes) and `CookieReply` (64 bytes). The generator is a build-time tool only; the generated C is checked in.

---

## 9. Milestones

Each milestone ends with everything building in all presets and all tests green. Do them in order.

**M0. Scaffolding.** CMake, presets (debug, release, asan, tsan, fuzz), warnings as errors, `STYX_ASSERT`, GoogleTest, CI for GCC and Clang plus a 32-bit build. Vendor HACL\* (K4) and liburcu.
*Done when:* an empty test passes in every preset and CI.

**M1. Reference implementation, vectors and the Noise\* check.**
- Write `tools/refimpl/` in Python 3 from **this document only** (not from the C++ code), using the `cryptography` package for X25519 and ChaCha20-Poly1305 and `hashlib` for BLAKE2s. It is an independent oracle, so it must not share code or authorship shortcuts with the C++.
- Generate vectors with fixed static keys, fixed ephemerals, fixed PSK (zero and non-zero) and a fixed clock: both handshake messages, mac1, mac2 with and without a cookie, a cookie reply, both transport keys, and the first three data packets each way including a keepalive and a padded packet.
- Do K1, K2 and K3. Record the outcomes.
*Done when:* vectors are checked in and K1 has a written decision.

**M2. Primitives and parsing.** C++ wrappers over HACL\* for every primitive in §2.1, with RFC test vectors (RFC 7748 for X25519, RFC 8439 for ChaCha20-Poly1305, RFC 7693 for BLAKE2s, the XChaCha draft). The EverParse description and generated validators for all four messages. Fuzz targets for each validator.
*Done when:* all primitive vectors pass, and validators reject every wrong length and every non-zero reserved byte.

**M3. Handshake and cookies.** Initiator and responder, the responder pipeline (§3), cookies (§2.4), timestamps (§2.3).
*Done when:* the C++ reproduces every handshake vector byte for byte, and fuzz targets for the responder pipeline run clean under ASan and UBSan for at least one CPU-hour each.

**M4. Keypairs, sending and receiving.** Slots and transitions (§4), RCU publication and reclamation, the send path (§5), the receive path split into `decrypt` and `commit` (§6), the replay window, allowed IPs.
*Done when:* data-packet vectors match, and all tests in §10.2 and §10.3 pass under ASan and TSan.

**M5. Interop.** A test-only harness (`tests/netns/`, not production code) that drives the library over a plain blocking UDP socket and a TUN device in a network namespace, against the Linux kernel WireGuard module and wireguard-go.
*Done when:* every scenario in §10.4 passes in CI's privileged job.

---

## 10. Tests

### 10.1 Golden vectors

From M1. Any change to crypto, handshake or generated code must pass them unchanged. One transcript is also cross-checked once against a capture from a real WireGuard handshake (from the M5 harness), so the Python reference is not the only oracle.

### 10.2 Unit and property tests

- **Nonce uniqueness:** across many randomized handshakes, `send_key ≠ recv_key`, and the set of (key, nonce) pairs used by both sides together has no duplicates, including across rekeys.
- **Replay window:** in-order, reordered within the window, duplicate, too old, a jump far ahead, wraparound of the ring, and a forged counter that fails decryption leaving the window unchanged. Port Linux WireGuard's counter self-test cases.
- **Slots:** every row of §4.2, including "the responder never sends under `next`" and "a replayed initiation never replaces `current`".
- **Timestamps:** strictly increasing across a wall clock that steps back by an hour.
- **Padding:** every inner length from 0 to MTU round-trips and the padding is stripped correctly.
- **Allowed IPs:** inner source outside the peer's prefixes is dropped on receive.

### 10.3 Known bug classes in WireGuard implementations

Robben and Vanhoef, *Security Testing of WireGuard Implementations* (2026), list bugs that shipped in real implementations. One test each:

- low-order and all-zero X25519 results are rejected;
- no nonce reuse across directions or after a rekey;
- 64-bit counters on the 32-bit build;
- the cookie is bound to source IP **and** port;
- cryptokey routing checks the inner **source** on receive;
- keys are cleared with a non-elidable zeroize (check the generated assembly or use a test that inspects freed slab memory under a poisoning allocator).

Plus a reclamation stress test: several threads keep encrypting with a keypair while another retires it; under ASan and TSan, no thread ever reads freed or zeroed key memory.

### 10.4 Interop (netns, root)

Styx against kernel WireGuard and against wireguard-go, with Styx as initiator in one run and responder in the other:

- handshake, data both ways, keepalive;
- rekey during a saturating transfer, with zero packet loss across the switch;
- simultaneous initiation from both sides;
- responder forced "under load", so the cookie path is exercised end to end;
- Styx client wall clock stepped back one hour, still connects to a stock responder.

### 10.5 Fuzzing

libFuzzer (and AFL++ where convenient) with ASan and UBSan, one target each for: the four validators, the responder pipeline from raw bytes, message-2 handling at the initiator, cookie-reply handling, and the data receive path through `commit()`. A differential target that feeds the same bytes to the C++ and to wireguard-go's handshake code and compares accept/reject is welcome but optional.

---

## 11. Performance expectations

This feature is not benchmarked end to end (there is no I/O yet), but the hot-path functions are measured with a micro-benchmark from M4 so later features have a baseline:

- `decrypt()` + `commit()` per packet, at 64, 512 and 1420-byte payloads, single core.
- `encrypt()` per batch of 1, 8 and 64 packets.
- Report cycles per byte and per packet, median and interquartile range over repeated runs, with CPU model, compiler, flags and frequency-scaling state stated (Hoefler and Belli, *Scientific Benchmarking of Parallel Computing Systems*, SC 2015).

Expectations, to be confirmed by measurement: header parse and index lookup in tens of nanoseconds; the AEAD dominates everything else at 1420 bytes; no allocation, lock or system call on either path. A profile that shows otherwise is a bug in this feature.

---

## 12. Definition of done

- M0 to M5 complete, all tests green in CI for GCC and Clang, debug and release, ASan, TSan and the 32-bit build.
- Golden vectors checked in and matched byte for byte.
- Interop scenarios pass against both stock WireGuard implementations.
- Fuzz targets run clean for the stated time.
- `docs/decisions/` has entries for K1 to K4 and anything else that deviated from this document.
- No code outside this feature's scope (no production I/O, threads, timers or firewall code).
