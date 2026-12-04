# 0023: Check K3, multi-queue TUN

**Status:** accepted (Feature 2 M3).
**Date:** 2026-12-04

## Context

Feature 2 §3.4 opens the TUN device with `IFF_MULTI_QUEUE`, one queue fd
per worker, and relies on the kernel to pick the queue per flow, so one
flow is encrypted on one worker, in order. Check K3 asks to confirm that
transmitted flows spread across the queues by flow hash, that one flow
stays on one queue, and to record what decides the queue on the CI kernel.

## What was checked

`tests/netns/engine/tun_mq_test.cpp` (in `styx_netns_engine_test`, label
`netns`, root, own network namespace). It opens 4 queues of one device with
`os::open_tun_queue` (the engine's code), gives the device 10.200.0.1/24,
and sends UDP to 10.200.0.2, which the kernel routes out through the TUN.

- **FlowsSpreadAcrossQueuesAndEachStaysOnOne.** 64 flows (source ports
  20000 to 20063), 20 packets each, interleaved. Every packet of a flow must
  be read from one queue, and the flows must use at least 3 of the 4 queues.
- **ReportsWhetherAFlowFollowsTheQueueThatWroteIt.** 16 flows are sent and
  their queues noted. Then, for each flow, a reply packet (10.200.0.2:9000 to
  the flow's source port) is written into the *next* queue, as a worker
  writes a decrypted packet. The flows are sent again; each must still use
  one queue, and the test reports how many moved to the queue that wrote
  their reply.

## Outcome

Development host, Linux 7.2.14, privileged `ubuntu:24.04` container: both
pass.

- 64 flows over 4 queues: 300, 480, 180 and 320 packets (15, 24, 9 and 16
  flows). Each flow stayed on one queue.
- 16 of 16 flows moved to the queue that last wrote a packet of the same
  flow.

**What decides the queue:** with no steering eBPF program attached
(`TUNSETSTEERINGEBPF`, which the engine does not use), the kernel's
"automq" selection (`tun_automq_select_queue`). It computes the packet's
symmetric flow hash and looks it up in the device's flow table. That table
records, for each flow hash, the queue that last wrote a packet of that
flow into the kernel. If the flow is there, it uses that queue; otherwise
it scales the hash to the queue count (`hash * queues >> 32`). Flow entries
expire after about 3 s without traffic.

**What this means for the engine.** Inbound traffic of a peer is steered to
its owner worker (§3, decision 0022), which writes the decrypted packets
into its own TUN queue. The replies of those flows are then read from the
same queue, so the owner worker encrypts them too: a flow's two directions
meet on one worker, and its cache lines stay there. Flows that start inside
the tunnel's local side (no inbound packet yet) are spread by hash. Either
way, one flow is read from one queue at a time, in order, which is the
property §3.4 needs. A flow can move once, when the first reply is written
by another queue; packets already read from the old queue are encrypted
there, so at that moment two workers may each hold packets of the flow.
Feature 1's per-batch counter reservation already makes concurrent sends
to one peer safe (§3.4). The receiver's replay window tolerates the
reordering.

The CI kernel is checked by the same test in the privileged netns job when
the branch is pushed; this record is updated if it differs.
