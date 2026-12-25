# 0051: Feature 5 E4, the index table and allowed IPs as built

**Status:** check done, 2026-12-25. One question for the owner (end).
Code at `27887be` (= `d4bb7f1` plus the Feature 5 specification).

## Index table (`session/index_table.{hpp,cpp}`, decision 0015)

**Structure.** One array of `std::atomic<u64>`, sized once in the
constructor to `bit_ceil(4 × max_live)` slots. Direct-mapped: an index
lives only in slot `index & mask`. A slot word packs the index (bits 0 to
31), a tag (empty, reserved, handshake, keypair; bits 32 to 33) and a
30-bit value (a `PeerId` or a keypair slab slot).

- `find(index)`: one acquire load and a compare. No probing, no
  tombstones, no lock, no hash (indices are random).
- `allocate(filter)`: draws random 32-bit values until the filter accepts
  one whose slot is empty, then claims it with a CAS (tag reserved). A
  live count (its own cache line) caps live indices at `max_live`, so the
  table is never more than a quarter full.
- `bind_handshake`, `bind_keypair`: release-store the word (holder only).
- `release`: store 0 (holder only).
- Removal leaves an empty slot at once: direct mapping needs no tombstone.

**Sizing in the engine.** `index_table_live_for(max_peers, workers)`
(`engine/shared.cpp`) takes the largest of 5 × `MaxPeers`
(`SessionTable::indices_per_peer` = 5: previous, current, next, a pending
initiation, a response before the next it replaces is retired), the
filtered share below, and 64 (so the table has at least 256 slots).

**Owner filter.** `owner_accepts` (`engine/startup.cpp`) keeps only
indices with `(index & 0xff) % W == owner_of(peer)`, where
`owner_of(p) = p % W`. The reuseport BPF program steers on the same byte
(`os/reuseport_bpf.cpp`: load byte 4 of the datagram, `% W`). Because
the slot is the index's low bits, each owner can use only the slots whose
low byte it accepts; `index_table_live_for` sizes the table so each
owner's share is at most a quarter full too.

**Callers.**

| Caller | Thread | Calls |
|---|---|---|
| `SessionTable::decrypt` (`session/sessions.cpp`), from `Worker::on_data` | worker | `find` (every data packet) |
| `HandshakeEngine::handshake_owner` (from `on_response` and the others) | handshake | `find` |
| `HandshakeEngine::on_cookie_reply` | handshake | `find` (the keypair case, under `RcuReadLock`) |
| `HandshakeEngine::allocate_index`, from `create_initiation` and `on_initiation` | handshake | `allocate(filter)` |
| `create_initiation`, `on_initiation` | handshake | `bind_handshake`, `release` (failure paths) |
| `cancel_pending`, `on_response` | handshake | `release` |
| `SessionTable::install` | handshake | `bind_keypair` |
| `SessionTable::retire`, from `install` (displaced slot), `retire_all` and `promote` | handshake (`install`, `retire_all`), **worker** (`promote` from `commit`) | `release` |
| `startup.cpp` | control, before threads | constructs it |

`SessionTable::keypair_at` resolves a keypair entry to its slab slot.
`control.cpp` reads keypairs through `SessionTable::slots`, not the table.

## Allowed IPs: two structures

**Receive check** (`session/allowed_ips.{hpp,cpp}`, Feature 1 §6.1 step
12). `AllowedIps` is a `std::vector<IpPrefix>` per peer inside
`SessionTable::PeerState`; `contains(family, addr)` is a linear
`any_of`. Set by `SessionTable::set_allowed_ips` (control, at startup, from
`startup.cpp`); read by `SessionTable::commit` on the peer's owner worker,
once per delivered packet, on the inner **source**.

**Send lookup** (`engine/shared.{hpp,cpp}`, Feature 2 §9). `RouteTable`
is one `std::vector<Route{IpPrefix, PeerId}>` for all peers, stable-sorted
longest prefix first by `finish()`; `lookup(family, destination)` returns
the first match. Built by `startup.cpp` before threads start; immutable;
read by every worker:

- `Worker::route_and_send` (`Offload = off` path): once per packet.
- `Worker::on_tun_read` (virtio-net header path): once per TUN read, so
  once per super-packet.

Both use `IpPrefix::contains` (whole-byte compare, then a mask). Neither
supports change at run time: `AllowedIps::assign` is not safe against
readers, and `RouteTable` has no add after `finish`.

`IpPrefix::parse` (configuration text) is used by `interim_config.cpp`.

## What this means for §6

- **§6.2 replaces both** structures with the one trie: the send lookup
  (destination, longest match) and the receive check (source, must map to
  the packet's peer). The receive check becomes "trie lookup of the source
  returns this peer", as kernel WireGuard does.
- **§6.3 run-time peers** need the trie (neither list can change under
  readers) but not a new index table: the table is sized for `MaxPeers` at
  startup, so adding peers up to `MaxPeers` needs no resize.
- **§6.1 says only the handshake and control threads write** the index
  table. Today a worker also writes: `commit` → `promote` → `retire` →
  `release`, when the first packet under a new keypair retires the
  previous one. That must stay on the owner (stage 3), which §5.3 already
  requires.

## For the owner: §6.1

§6.1 asks for open addressing with tombstones, rebuilt and republished by
RCU at a load threshold. The table today already gives what §6.1 wants
from it (fixed power-of-two capacity at least 4 × live, lock-free readers,
no hash function) with less: one load per lookup, no probing, and removal
without tombstones, so nothing to rebuild. Open addressing would add
probe chains and tombstone reclamation to the data path's lookup.

Proposal: keep the current table behind its interface and drop the §6.1
replacement from M4, unless there is a reason I am missing (for example,
keying on bits 8 to 31 so the owner byte does not shape slot use; the
sizing above already accounts for it).
