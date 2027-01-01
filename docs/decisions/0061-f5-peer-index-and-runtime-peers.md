# 0061: Feature 5 M4, the peer index and run-time peers

**Status:** built, 2026-12-26, while the owner was away. The choices
marked **provisional** below were made under the coordinator's brief
(21:33Z: "take my recommendation, mark it provisional"). The owner has not
confirmed them yet.

## What was built

| Spec | Built |
|---|---|
| §6.1 index table | Not replaced. The current table stays, as 0051 proposed. **Provisional:** 0051's question to the owner is still open. |
| §6.2 allowed IPs | `SessionTable` owns one `PrefixTrie` (0056), shared by every peer. `set_allowed_ips` replaces a peer's prefixes. A prefix that another peer holds moves to the new peer, as `wg set` does. Step 12 accepts a packet only if the **longest match** for its inner source is this peer. The worker's send-side `RouteTable` is gone: workers call `sessions->route()`. |
| §6.3 run-time peers | Control `add_peer` / `remove_peer`, the handshake thread's `add_peer` / `remove_peer` requests, and `configure_slot` (engine/peers.cpp). Startup uses the same path. |
| §11.1 | `RuntimePeers.*` tests: wipe on remove, a staged slot, refused keys, colliding keys, prefixes moving. `IpPrefixTest` replaces the old per-peer list tests. |
| §11.2 | `NetnsPipeline.w4.{kernel,wggo}.churn` (details below). |
| §11.4 | `fuzz_session_trie`: insert, remove, remove_peer and lookup sequences checked against a linear reference. It keeps one trie for the whole run, because the trie's destructor waits for an RCU grace period. |

### Removing a peer

1. Control marks the peer removed, sets its intent to disabled, takes its
   prefixes out of the trie, and queues `remove_peer` to the handshake
   thread.
2. The handshake thread cancels any pending handshake, drops the key from
   its index, and replaces the slot's `PeerSecrets` with a zero key. The
   old element's destructor wipes the static-static DH result, the PSK,
   the pending ephemeral and the cookie at once. This happens sooner than
   the `call_rcu` that §6.3 describes; it is safe because only the
   handshake thread reads these secrets.
3. Keypairs retire through the existing `retire_all` and `call_rcu`.
   Packets staged for the peer are dropped and counted as
   `staged_dropped_removed`.
4. The slot drains for one grace period (`urcu_memb_call_rcu` sets a done
   flag). The next stats tick frees it. `~Control` runs a barrier if a slot
   is still draining.

### Adding a peer

- Control checks that the key is not already used by a present slot.
- It picks a free slot owned by the worker with the least data packets in
  the last stats second, trying busier workers if that one has no free
  slot. The owner is still `slot % workers` (Feature 2 §3.2). Choosing the
  slot is how the owner is chosen, so `PeerTable`'s owner stays immutable.
  **Provisional.**
- The key and PSK are copied into a per-slot `PeerSetup` staging area in
  locked memory, so they never sit in plain memory. The handshake thread
  builds the peer from it and then wipes it.
- A low-order key or a key already in use is refused there. The handshake
  thread reports `peer_added` with a refusal flag, and control removes the
  slot again (logged as `peer-refused`).
- The lifecycle driver resets the slot's automaton state and timer
  (`LifecycleDriver::configure`). Without this, a re-added peer inherited
  its old REKEY_TIMEOUT backoff. The churn test caught it: the first
  initiation after a re-add came 1 to 5 s late, or not at all.

### No allocation after READY

The churn test found that the handshake thread allocated a hash-map node
on every `add_peer` (7 allocations in 7 additions). `by_static_` is now a
fixed open-addressing table built at create. It has power-of-two capacity
of at least 2 × max_peers, uses linear probing, and deletes by backward
shift, so there are no tombstones. Its hash reads the first 8 key bytes.
That is fine because only configured keys are ever inserted (Feature 1
§6.1). `RuntimePeers.KeysThatShareAHashStayFindableAcrossRemovals` puts
five keys on one probe chain and removes two from the middle.

All `max_peers` `PeerSecrets` and `PeerSetup` elements are built at create.
`LockedArray::replace` swaps one element in place.

### Memory lock budget

The staging array adds 64 bytes per slot of locked memory. At 65,536 peers
the budget is 370,675,712 bytes. `packaging/styx-engine.service` now sets
`LimitMEMLOCK=371195904` (354 MiB). Decision 0025's figure is history.

### Churn test (testhooks)

- `--test-churn-every S --test-churn-count N`: every S seconds of the stats
  tick, control removes the last configured peer, or adds it back from a
  saved copy of its configuration. In the netns harness the last peer is
  the live one; peer 0 is the dummy.
- The test runs W = 4 against kernel WireGuard and against wireguard-go,
  with S = 2 and N = 14, so 7 removals and 7 additions.
- Meanwhile it pings both ways every 10 ms for 30 s.

The test passes only if all of these hold:
- exactly 7 removals and 7 additions are logged, and no refusals;
- at least 8 handshakes complete (the first, plus one after each re-add);
- A receives between 25% and 90% of its pings. The upper bound shows that
  the removals really stopped traffic; the peer is gone for 14 of the
  30 s;
- the engine is still alive afterwards, and pings work both ways;
- SIGTERM exits with 0;
- the allocation guard reports no worker or handshake-thread allocation
  after READY.

Result: both pass, against kernel WireGuard and against wireguard-go.
Loss is 46.7% to 47.1% each way, which matches the 14 s of removal. After
each re-add the handshake completes 3 to 10 ms after `peer-added`.

A first version churned peer 0 by mistake. That is the idle dummy, so the
test passed with 0% loss without ever removing a live peer. It now
churns the live peer, and the handshake and loss checks above make sure
it does.

## Fixed on the way

`fuzz_data_receive`'s oracle still allowed an IPv4 IHL below 5. Since 0057,
Wire.3d's `InnerIpv4` rejects that, so the target trapped on inputs such
as `44 ee 00 20 …` (IHL 4). The oracle now requires IHL ≥ 5. This is a
test change, listed here for the owner. It makes the oracle match the
validator; it does not loosen any check in the engine.

## Checks

- Lint: clang-format and clang-tidy (testhooks build and debug-clang) are
  clean.
- Presets: all green on gcc-13 and clang-19 (debug, release, asan, tsan),
  i386 and fuzz. One exception: the fuzz preset's `UbsanGate` fails when
  ctest runs without the preset's `UBSAN_OPTIONS`, and passes with them.
- netns (debug build, labels netns without slow): 98 of 98 pass, the churn
  tests included. The lifecycle runs (label slow) were started after this
  commit; their result is recorded with M5.
- `fuzz_session_trie`: 200,000 runs in ctest.
- `fuzz_data_receive`: clean over 15 runs of 20,000.

## For the owner (provisional)

1. **§6.1:** keep the current index table (0051's proposal).
2. **Owner choice by slot:** picking the slot picks the owner (least
   traffic). Owners stay immutable, and no peer moves between workers.
3. **Handshake secrets are wiped at removal,** not after a grace period.
   This is safe because only the handshake thread reads them.
4. **The staging area is in locked memory,** with the LimitMEMLOCK change
   above.
5. **A2 still has no control-socket command.** Until one exists, only the
   testhooks churn calls `add_peer`.
