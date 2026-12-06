# 0032: Feature 3 C3 to C5, endpoint writers, source address, config path

**Status:** check, Feature 3 M0, 2026-12-06.

## C3. Who writes a peer's endpoint

**Checked:** every `endpoint(...).store` and every use of the handshake
source address, at `04c7376`.

- **Writers:**
  - control, before any thread starts (configuration);
  - after that, only the owner worker, in `Worker::roam`, when
    `SessionTable::commit` reports `endpoint_candidate` (a new highest
    counter).
- **The handshake thread never writes the endpoint.** It answers an
  initiation at the job's source address (`job.source`) and sends its own
  initiations to the stored endpoint. `session::HandshakeEngine` has no
  access to the peer table.

**Outcome:** there is no second writer to fix. §7.3's endpoint proposal
is still needed, for a different reason: today **a handshake message from
a new address never moves the endpoint** (WireGuard's (g), decision 0031).
After a peer roams, the engine keeps sending to its old address until the
first data packet arrives from the new one. The confirmation keepalive
after a response from a new address also goes to the old, stored
endpoint (decision 0030, row 7). §4.5's `SendKeepalive{to = src}` and
§7.3 fix both.

## C4. Per-peer local source address

**Checked:** `src/` and `tests/` for `IP_PKTINFO`, `IPV6_PKTINFO`,
`IPV6_RECVPKTINFO` and `msg_control`.

**Outcome:** none in `src/`. Workers send with `sendmmsg` and receive with
`recvmmsg`, with no control messages, from sockets bound to the wildcard
address. The kernel picks the source address per packet, so Styx keeps no
per-peer source address.

As C4 says: record it and do nothing. The automaton still emits
`ClearSourceAddress` where WireGuard clears it: on retransmission, the
stale rule and `PathChanged`. That keeps it conformant with the traces in
§11.1. The driver executes the action as a no-op, so a later feature that
adds `IP_PKTINFO` only has to implement it.

## C5. The engine config and `wg setconf`

**Checked:**

- how the netns tests configure both sides (`tests/netns/run.sh`,
  `tests/netns/engine/test_engine_running.py`);
- what `wg setconf` does with the engine's extra sections. Tried with
  wireguard-tools v1.0.20210914 in the `styx-ci:24.04` image, against an
  interface that does not exist, so only parsing runs.

**Outcome:**

- **The tests never give the engine's config to `wg setconf`.** The
  engine reads `engine.conf`, written by `start_engine` with its `[Styx]`
  section. The stock peer is configured separately, with `wg set`
  commands. Nothing passes one file to both.
- **`wg setconf` rejects both extra sections:**

| File | `wg setconf` |
|---|---|
| `[Interface]` + `[Peer]` only | parses; fails later at "Unable to modify interface" (no interface, no root) |
| plus `[Styx]` | `Line unrecognized: '[Styx]'`, "Configuration parsing error" |
| plus `[StyxPeer]` | `Line unrecognized: '[StyxPeer]'`, "Configuration parsing error" |

- **What this means for the documents.** Feature 2 §9's claim that "the
  same file can feed `wg setconf` in tests" holds only once the Styx
  sections are removed. So does A9's aim of keeping `[Peer]` readable by
  `wg setconf`. The `[Peer]` sections are unchanged and parse; the file
  as a whole does not.
- **Proposed for M2:** `[StyxPeer]` takes the same path as `[Styx]`.
  - The engine parses it.
  - Tests that need a stock-readable file strip every `[Styx*]` section
    first: a small `strip_styx` helper in `run.sh`, which is a test-side
    change only.
  - `docs/features/02-engine-runtime-skeleton.md` §9 is corrected to say
    so.
  - No test uses `setconf` with the engine's file today, so nothing
    depends on the claim.
