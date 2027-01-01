# Feature 5: Parallel Crypto Pipeline and Peer Index

**Status:** designed, not started. Work on branch `feature-05-crypto-pipeline`, created from `main` after the Feature 4 bug fixes (decision 0048) are merged. Commit locally only. Do not push.
**Read first:** [`docs/ENGINEERING.md`](../ENGINEERING.md), then `docs/features/01-wire-protocol-and-sessions.md` §4 to §6 (slots, counter blocks, the receive split into `decrypt` and `commit`), `docs/features/02-engine-runtime-skeleton.md` §1 to §3, §5 to §8 (threads, rings, steering, buffer pool, worker loop, peer object, liveness), `docs/features/03-peer-lifecycle-and-timers.md` §6.6 (worker hooks), and `docs/features/04-data-plane-io.md` §3, §4, §9 and §15 (send and receive paths, per-batch hoisting, CF-4 accounting). Then read every file in `docs/decisions/`, in particular 0026, 0029 and 0043 to 0048: this feature splits the worker loop into stages and must keep everything those decisions put there.
**Delivers:** AEAD work for one peer spread across workers, with per-peer order kept; the replay window, slot promotion, roaming and nonce reservation still on one thread per peer; a lock-free index table and a shared allowed-IPs trie replacing Feature 1's simple versions; adding and removing peers at run time inside the engine; the throughput target (3× Feature 2's single-flow baseline), CF-4 (50 cycles) and the send-syscall target (0.05 per packet), all carried here from Feature 4; and a benchmark against kernel WireGuard, wireguard-go and BoringTun.
**Does not deliver:** control-socket commands for adding peers (Feature 9), path MTU (Feature 6), routing and firewall (Feature 7), exported metrics (Feature 10), multi-buffer small-packet AEAD kernels (§12).

Nothing on the wire changes.

---

## 0. Assumptions and checks

Confirmed by the owner on 2026-12-25 unless marked otherwise. Keep each one local so it stays cheap to change.

- **A1. Per-owner slot table with per-peer retirement is a trial** (owner: "a little risky with parallel execution"). It sits behind an interface (`InflightTable`) so per-peer rings can replace it. The M2 stall test (§11.3) decides.
- **A2. Peers can be added and removed at run time inside the engine** (an internal API plus tests). No control-socket command yet.
- **A3. Run commit (§6.4) is built only if the M2 profile shows `commit()` above about 15 cycles per packet.** *Unconfirmed by the owner*: profile first; do not build it without a measurement and a decision file.
- **A4. The 3× target is measured with W = min(5, physical cores)**, and the report states the cores used.
- **A5. Not in this feature:** multi-buffer ChaCha20-Poly1305 for small packets, and hashing inner flows into the outer source port.
- **A6. Thresholds** from the 2026-12-25 virtio measurement (2 vCPUs, one flow): GRO gave 2.3 to 2.6 datagrams per receive (about 21 on veth); TUN super-packets carried 46 segments. Hence J_min = 16, T = 1, 16 slots, PoolLarge 256 (§3, §8). M2 confirms them with counters. Decision 0059 (provisional) changed them to J_min = 32, T = 2 and 32 slots; where §3 and §5.1 say 16, 1 and 16, read those.

**Checks** (M0, before code depends on them). Record each in `docs/decisions/` from the next free number.

- **E1. Ceiling without crypto.** Add a null-AEAD option to `styx-engine-testhooks` only (invariant 11; `release-audit` must prove the release binary lacks it). Run the single-flow netns test with it, W = 1. The result is the most parallel crypto can give, because the kernel side of one flow stays serial. If it is under 3× Feature 2's M5 baseline in either direction, stop and report before M1.
- **E2. Cores.** Record physical cores, SMT siblings and frequency behaviour on the owner's laptop and on the CI runners; say whether 5 workers fit without sharing physical cores.
- **E3. Itemise the remaining CF-4 cycles** (94 send / 164 receive after decision 0046) by part of the loop, with `perf annotate` on the release preset on mains power. Name the mechanism in this document that removes each item, or say none does. If the untouched items exceed 50, stop and report before M2.
- **E4. Index table and allowed IPs as implemented.** Describe Feature 1's current implementations, their interfaces, and every caller Features 2 to 4 added.
- **E5. Decision 0048 in the code.** Confirm the three rules of §7 against the fixes: the one-datagram-at-a-time resend after a refused GSO send, the exit with code 1 when the TUN disappears, and where the "first send since receive" mark is set.

---

## 1. Principles

1. **Move work between cores in large units.** A cross-core handoff costs about 255 cycles (Feature 2's MPSC push, 4 producers) plus one cache line for the done flag. That is only acceptable spread over 16 or more packets.
2. **Only the AEAD moves.** Everything that must be serial per peer stays on the peer's owner worker: nonce reservation, the replay window, promotion, roaming, wire order.
3. **Inline first.** When the owner keeps up, it does its own AEAD and nothing is handed off. Parallelism appears only when there is a backlog and an idle worker.
4. **Buffers never change owner.** A helper reads and writes bytes in place in the owner's buffers and never frees or allocates.
5. **The serial stage sets the ceiling.** With the AEAD at about 90 % of today's worker time, speedup with N workers is at most 1 / (0.1 + 0.9/N + d), where d is the handoff overhead as a share of today's per-packet time. 3× needs N ≥ 4 and d ≤ about 1 %. Every cycle cut from the serial stage raises the ceiling.

---

## 2. Stages

Each worker remains a `styx-wN` thread; there is no new thread role.

| Stage | Runs on | Send | Receive |
|---|---|---|---|
| 1 | owner | TUN read, segment, allowed-IPs lookup, counter block reservation (§5.2), endpoint read, open a slot | `recvmmsg`, steering checks, index lookup, replay pre-check, group into a job (§3), open a slot |
| 2 | owner or a helper | AEAD encrypt in place | AEAD decrypt in place, tag check per packet |
| 3 | owner | retire slots in per-peer order; `sendmmsg` (merging consecutive retired jobs for the same socket); the "first send since receive" mark | retire in per-peer order; `commit()` per packet in counter order; coalesce; TUN `writev` |

"Owner" on receive is the peer's owner worker (Feature 2 §3). On send it is the worker whose TUN queue produced the packet (Feature 2 §3.4); several workers can send for one peer, as today.

---

## 3. Jobs

- **Send job:** one TUN super-packet (all its segments).
- **Receive job:** the data packets for one peer from one `recvmmsg` drain, gathered across GRO batches until J_min = 16 segments or the drain ends. A GRO batch alone is too small (2 to 3 datagrams on virtio).
- **Inline rule:** a job with fewer than J_min segments, or any job while the owner has no other job waiting, runs stage 2 inline on the owner.
- **Offload rule:** when more than T = 1 job is waiting (one running, one ready), the owner pushes the extra jobs onto its own deque and, if no helper is awake, rings one sleeping worker's doorbell. At most one doorbell per transition into backlog.
- **Push mode (decision 0064, owner decision 2026-12-26):** after two passes in a row that each queued a full job, the owner leaves its queued jobs to helpers and runs only stages 1 and 3. At the end of a drain it keeps two jobs per pulling helper and runs the newest of the rest. If nothing was stolen since the last pass, it runs them all. A pass that queues no full job ends push mode.
- A job carries: slot index, peer id, keypair pointer (captured in stage 1 under RCU), buffer references, segment count, and direction. It is at most 64 bytes.

---

## 4. Work stealing

- One Chase–Lev deque per worker, fixed capacity, allocated at startup. The owner pushes and pops at the bottom with no read-modify-write on the uncontended path; a thief steals from the top with one CAS.
- A worker that has served its own sources and has nothing to retire tries to steal one job from other workers, starting at a random victim. If every deque is empty, it returns to `epoll_wait`. **No busy polling.**
- **Pulling helpers (decision 0064):**
  - A shared count holds the helpers that are pulling. A helper that steals keeps pulling until every deque is empty. It then parks: it announces the sleep, drops the count, and looks once more.
  - In push mode, an owner wakes a sleeping worker while waiting jobs exceed twice the pullers. Otherwise it wakes one only when nobody pulls.
  - The woken worker holds a token that counts it as pulling.
  - The owner reads the count with a seq_cst read-modify-write after the push. `tests/genmc/push_wake.c` checks that no wake-up is lost and no count leaks.
- A thief wraps each job in its own `rcu_read_lock` / `rcu_read_unlock`. The keypair captured in stage 1 cannot be zeroised (`call_rcu`) before the job ends (invariant 6).
- After stage 2 the thief stores the slot's done flag (release) and rings the owner's doorbell if the owner is asleep.
- A thief never holds a job across an `epoll_wait` and adds one to its heartbeat per job, so a stuck job shows up as a stuck thief in Feature 2's liveness check.
- Testhooks-only knob `StealAlways` (T = 0, J_min = 1): forces the pipeline on so every existing network test can also run with it engaged.

---

## 5. Correctness rules

### 5.1 Per-peer order (A1)

`InflightTable`, one per owner and direction, 16 slots. Each slot holds a peer id, a per-peer sequence number, a state (free, open, done) and the job. The owner retires a slot when it is done **and** no earlier unretired slot belongs to the same peer. The scan covers at most 16 slots. A job held by a slow or preempted helper then delays only its own peer. When all 16 slots are busy, stage 1 stops taking input (backpressure, never allocation).

### 5.2 Nonces

Counter blocks are reserved in stage 1 by the owner, exactly as Feature 1 §5 does now. The check against `REJECT_AFTER_MESSAGES` uses the **last** counter of the block: a block that would cross the limit is not used, and the packet is staged as for a missing keypair. Jobs in flight on several cores must never straddle the limit.

### 5.3 Receive

The replay pre-check runs in stage 1, so known replays are never dispatched. Stage 2 marks each packet that fails its tag; stage 3 skips it. `commit()` runs only on the owner, per packet, in counter order. The accept/reject result is identical to Feature 4's for every input.

### 5.4 One-pass AEAD from helper threads

The one-pass ChaCha20-Poly1305 (decision 0046) is glue around HACL\* code and now runs on new threads. Add a differential test: helper threads encrypt and decrypt random lengths (0 to 65,535 bytes), alignments and headroom offsets with it and with HACL\*'s reference AEAD, and the outputs must match. RFC 8439 vectors stay in the gate.

---

## 6. Peer index

### 6.1 Index table

Replace Feature 1's simple table behind its existing interface. Open addressing, fixed capacity (power of two, at least 4 × the maximum live indices), keyed on receiver-index bits 8 to 31 (bits 0 to 7 already choose the owner, Feature 2 §3.2). Indices are random, so no hash function is needed. Readers are lock-free under RCU; only the handshake and control threads write. Deletions use tombstones that are reclaimed when the table is rebuilt and republished by RCU at a load threshold.

### 6.2 Allowed IPs

Replace the per-peer linear lists with one path-compressed binary trie per address family, shared by all peers, published by RCU (the structure kernel WireGuard uses). Writers are the control thread only and publish new nodes before linking them. Lookups are lock-free and bounded by prefix length. Inserting a prefix another peer holds moves it, as `wg set` does.

### 6.3 Run-time peers (A2)

`add_peer` and `remove_peer` on the control thread. A new peer gets the owner worker with the least measured traffic over the last second (ties: lowest id). Removal unpublishes the peer, its indices and its prefixes, then defers the free and key zeroisation with `call_rcu`. Staged packets for a removed peer are dropped and counted. The interim config path uses the same API at startup.

### 6.4 Run commit (A3, only if measured)

For a run of strictly consecutive counters above the window top, all authenticated, one window update replaces k sequential `commit()` calls. Anything else falls back to per-packet `commit()`. If built: a property test runs random batches through both and requires identical windows and identical accept/reject results.

---

## 7. Rules from the Feature 4 fixes (decision 0048; E5 confirms)

- **Refused GSO send:** only the owner sends (stage 3); helpers never touch a socket. 0048's fallback resends the same ciphertext one datagram at a time, in counter order, before the next slot is retired. Nothing is encrypted again.
- **TUN removed:** the engine exits with code 1 as 0048 does; in-flight jobs need no draining. On an orderly stop, workers stop reading input and stealing, owners wait for their open slots' done flags, retire them, then exit.
- **"First send since receive":** set in stage 3 on the owner, once per job, after the send.

---

## 8. Configuration

New or changed keys in `[Styx]`:

```
PoolLarge = 256           ; default raised from 128; minimum 16
```

J_min, T and the table size are constants in this feature (testhooks may override them). `Workers` keeps its meaning.

---

## 9. Counters

Per worker, in memory, logged as today: `jobs_inline`, `jobs_offloaded`, `jobs_stolen`, `steal_attempts_empty`, `inflight_full`, `doorbells_rung`, `nonce_block_limit_stage`. Per peer: `rx_tag_fail` (existing). Removal: `staged_dropped_removed`.

---

## 10. Repository layout added by this feature

```
src/styx/engine/   stages, job, inflight_table, ws_deque
src/styx/proto/    index_table (replaced), allowed_ips (trie, replaced)
tests/engine/  tests/proto/  tests/netns/pipeline/
bench/pipeline/    deque, retire, end-to-end per-packet
```

---

## 11. Tests

### 11.1 Structures (no sockets)

- Deque: single owner, many thieves, every job taken exactly once (stress, TSan). Under GenMC as well: the deque and the done-flag handoff are the new lock-free code most likely to hide an ordering bug that x86 never shows.
- `InflightTable`: random interleavings of done flags across peers retire every peer's slots in its sequence order, and never retire a slot early.
- Index table: insert, delete, lookup against a reference map under random operations; readers concurrent with writers under TSan.
- Allowed-IPs trie: random prefixes and lookups against a linear reference; concurrent readers.
- §5.4 differential AEAD test.

### 11.2 netns (root), W = 1, 2, 4

- Every existing netns test, also with `StealAlways`.
- Bulk TCP both ways against kernel WireGuard and wireguard-go: stream intact; no added inner reordering (`TcpExtTCPOFOQueue` not above the W = 1 run).
- Rekey during a saturating transfer with stealing active: zero keypair drops.
- Nonce uniqueness: a testhooks log of (keypair, counter) for every sent packet over 60 s at W = 4 has no duplicates.
- 0048's three tests with `StealAlways` (§7).
- Add and remove peers under traffic: no crash, no leak (ASan), removed peers' keys zeroised.
- Allocation guard: zero allocations on workers after `READY`.

### 11.3 Stall test (decides A1)

A testhooks fault point holds a thief for 10 ms while it has peer A's job; repeat with the thief at `SCHED_IDLE` next to a CPU hog. Peers B and C on the same owner must see p99 added latency under **100 µs**, and peer A no more than the stall plus one job. If this fails, replace `InflightTable` with per-peer rings behind the same interface before M3, and record it in a decision file.

### 11.4 Fuzzing

Add a target for the index table and trie operation sequences (checked against the reference models). Existing targets stay.

---

## 12. Set aside in this feature

- Multi-buffer ChaCha20-Poly1305 for small packets: new, unverified vector code.
- Hashing inner flows into the outer UDP source port: leaks flow information and changes endpoint behaviour toward stock WireGuard peers.
- Moving a peer to another owner while it runs (load-based migration): only needed if one worker is overloaded by peers that are each small, which stealing already absorbs.

---

## 13. Milestones

Each milestone ends with all presets building, all tests green and the local CI jobs green for its gate. Commit locally; do not push.

**M0. Checks.** E1 to E5 in `docs/decisions/`. No production code except the testhooks null-AEAD option for E1. *Gate:* decision files exist; the owner has seen E1 and E3.

**M1. Structures.** Deque, `InflightTable`, index table, allowed-IPs trie, §11.1, microbenchmarks (push, steal, retire). *Gate:* §11.1 green in every preset including the 32-bit build; GenMC runs clean.

**M1b. Inner-packet restructure (owner decision 2026-12-25, after E3 / decision 0054).** E3 found about 80 send and 135 receive cycles in code this document did not touch. Build: segmenter header templates with incremental checksum updates; one inner parse per run of packets of the same flow instead of per packet; a coalescer that merges on that run; plus the two small fixes 0054 names (about 12 cycles). Behaviour stays byte-identical: the Feature 4 reference model and vectors, fuzz targets and the round-trip test must pass unchanged. Then re-run E3's measurement and set the CF-4 target from the result in a decision file for the owner. *Gate:* all presets green; vectors unchanged; new CF-4 numbers recorded.

**M2. Receive pipeline.** Stages on receive, jobs, stealing, §5.3, §5.4, counters. Profile `commit()` for A3. *Gate:* receive tests in §11.2 green; §11.3 stall test passed (or per-peer rings in place); A3 measurement recorded.

**M3. Send pipeline.** Stages on send, §5.2, merged `sendmmsg` in stage 3, §7. *Gate:* all of §11.2 green.

**M4. Peer index and run-time peers.** §6.1 to §6.3, the fuzz target. *Gate:* add/remove tests green; allocation guard clean.

**M5. Baselines.** §14 on mains power. *Gate:* targets met, or a decision file itemises the miss and the owner accepts a revised target.

---

## 14. Performance targets and benchmark

| Item | Target |
|---|---|
| Single TCP flow, each direction, netns | ≥ 3 × Feature 2's M5 baseline, W per A4, cores stated |
| CF-4, added cycles per packet over Feature 1's baseline (Feature 4 §15 accounting, now including handoff and retirement), bulk shape | at W = 1, receive ≤ 157 and send ≤ 86 (M1b plus 5%), plus the measured pipeline handoff, capped at 175 / 115 with push dispatch (owner decision 2026-12-26, decision 0064; 190 / 130 at W = 4, decision 0077; before: 165 / 95, decision 0057; 50 was missed in E3); report both the veth shape (~21 datagrams per GRO receive) and the virtio shape (~2.5) |
| Small-packet shape | within 100 send / 165 receive (decision 0046's regression limits) |
| System calls per packet, bulk TCP | send ≤ 0.05 (Feature 4 measured 0.092), receive ≤ 0.1 |
| CPU per byte at W = 1 | no worse than Feature 4 (the pipeline costs nothing when nothing is stolen) |
| Ping RTT, idle tunnel, p50 and p99 | no worse than Feature 4 by more than 5 µs |
| Ping RTT under a saturating upload, p99 | reported (Feature 4: +7 ms) |

**Known levers for CF-4.** E3's itemisation; merged `sendmmsg`; on receive, memoising the source parse, endpoint compare and activity tick on the last source address across a whole `recvmmsg` drain instead of per GRO batch (same result, since the source is the same); run commit if A3 allows.

**Comparison with other WireGuard engines (owner request, 2026-12-24).** Baselines: **kernel WireGuard**, **wireguard-go** (a recent upstream build that includes the 2023 TUN and UDP offload work; record the commit and confirm in M0 that its offloads are active), and **BoringTun** (a pinned crates.io release, not master; record the version). GotaTun replaces BoringTun only if BoringTun is stale or will not build. No engines with other protocols. Same topology, sender and statistics for all:

1. **CPU cycles per byte at the same fixed throughput.** Paced single flow at 1, 2 and 3 Gbit/s and at each engine's maximum, both directions. Count cycles for the whole machine (kernel WireGuard works in softirq and kworker threads, so per-process time misses it), minus an idle-tunnel baseline. Report cycles per byte and cores used.
2. **Throughput at equal core counts,** N = 1, 2 and 4. Kernel WireGuard ignores per-process pinning, so use the QEMU lab with an N-vCPU guest on each side; netns with pinning is the fallback, with any work that leaked to other cores recorded.
3. **Ping RTT** p50 and p99, idle and under a saturating upload.

No public claim that Styx is faster than kernel WireGuard until (1) and (2) exist.

Report median and interquartile range over repeated runs, with CPU model, compiler, flags, kernel and frequency-scaling state, on mains power. A profile that shows an allocation, a lock or a per-packet atomic read-modify-write on a worker is a bug.

---

## 15. Definition of done

- M0 to M5 complete; every preset, both compilers, the 32-bit build, the privileged netns jobs, `release-audit` and the `slow` label green locally.
- E1 to E5, the A1 stall-test outcome, the A3 measurement and every deviation from this document recorded in `docs/decisions/`.
- Feature 1's golden vectors and every earlier test unchanged and green, also with `StealAlways`. Never weaken an earlier test to make this feature pass.
- Invariants 1, 3, 5, 6 and 9 hold with stealing active (nonces, replay after authentication, handshake isolation, zeroisation after RCU, no allocation).
- Nothing pushed. The owner pushes.
