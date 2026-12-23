# 0046: Feature 4 M5, cache the receive peer per wakeup

**Status:** done, 2026-12-23. Follows 0045 item 1.

A GRO batch from the socket is nearly always one peer. `Worker::on_data`
looked up the peer's owner and activity record for every packet; it now
caches them per wakeup and looks them up again only when the peer
changes. The cache is reset at the top of each loop pass.

**Measured** (`m5-gro`, engine to engine, 3 runs, P-cores, mains):
CF-4 receive 164 to 159.8, 160.4, 161.9 cycles per packet. Send
unchanged (95 to 98). Unit tests: 404 of 404 pass (debug, GCC 13).

**What is left on receive** is spread out: `on_data` about 46 (bounds
checks), `parse_inner` 35, loop 22, coalescer about 33. Reaching 50 needs
interface changes (per-batch decrypt and commit in the SessionTable, and
a segmenter restructure), not more local trims.
