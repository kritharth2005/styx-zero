# 0072: Feature 6 M3, probing between Styx peers

**Status:** built 2026-12-31 on feature-06-path-mtu. Owner review pending
(written overnight under "go with what you feel is best").

## What M3 adds

- **Receive.** `SessionTable::commit` returns a new kind, `control`, for an
  authenticated plaintext whose first byte is `0xF1`. It has no source
  address, so there is no allowed-IPs check (§5). The worker parses it with
  the generated validator (`parse_ctl`). It counts a reject in
  `ctl_rx_bad`; a valid message goes to control as a `ctl` worker event
  with its kind, size and token. It never reaches the TUN. It touches only
  `last_rx`, as a keepalive does.
- **Driver.** `engine/path_driver.{hpp,cpp}` runs `pmtu::step` per peer on
  the control thread, with one wheel timer each, the way `LifecycleDriver`
  does. Inputs:
  - configure: at start and when a peer is added, with `PathMtu` and HIGH;
  - connected: the lifecycle's Up transition (a new `DriverIo::on_transition`
    hook), not every handshake: a rekey must not send a stock peer 3 more
    hellos every 2 minutes;
  - restart: the endpoint changed, or HIGH changed in the once-a-second
    route check;
  - disable: the peer was removed;
  - ack: from the worker event.
  The automaton's `set_mtu` output is the M2 `path` word. Off and Stock
  publish HIGH with the probing flag, as 0071 decided.
- **Acks.** Control answers each valid hello or probe with a 16-byte ack.
  A GCRA limit allows 10 a second per peer, burst 10; anything over it is
  counted in `acks_limited`.
- **Sending.** Control seals hellos, probes and acks like a keepalive
  (reserve, `seal_block`) on the owner worker's socket. The padding cap is
  the message's own size, so a probe is exactly `size` bytes and §5's "no
  padding" holds. A send stores `last_tx`, which counts as a keepalive for
  the timers, and never `last_data_tx`, so these messages do not keep an
  idle tunnel up.
- **Config.** `PathMtu = auto | off` in `[StyxPeer]`; default auto.
- **Counters.**
  - A `path-summary` line per peer: phase, E, probes, losses, blackholes,
    acks sent and acks limited.
  - `pmtu peer=N phase=X` and `pmtu-hello-tx` event lines.
  - `ctl_rx_bad` per worker in `mtu-summary`.

## Deviations (smallest sound ones; for review)

1. **IPv4 probes are sent by control, not by the owner worker (changes
   0066 C2).** There is no control-to-worker send channel. Adding one means
   a ring per worker and a new wake source for a few packets a minute.
   Instead, `os::send_df` sets `IP_PMTUDISC_PROBE` on the owner socket
   around one `sendto`, then sets OMIT again. The cost is that for those
   two system calls the owner's data packets also leave with DF set:
   - A packet that fits E is not affected.
   - A packet over E, which §4 would send whole during probing, can be lost
     if it falls in that window and the path is smaller.
   - There are at most a few probes per search, then one every 30 s while
     settled, when nothing over E is sent anyway.
   IPv6 uses the `IPV6_DONTFRAG` control message on that one datagram, as
   C2 planned.
2. **`ctl_rx_bad` is per worker, not per peer.** The worker that rejects a
   message has no per-peer counter block; a reject is rare and the peer is
   in the log.
3. **IPv6 outside has no 1340 path in test 1.** A 1340 IPv6 path carries
   inner packets of at most 1260 bytes, below LOW (1280). Without ICMP, no
   tunnel can carry IPv6 traffic over such a path, kernel WireGuard
   included. Test 4 (Small) therefore uses an IPv4 path of 1300, whose
   routers fragment the outer packets.
4. **The C6 test changes for a Styx receiver.** It now acks hellos instead
   of dropping them; that is the feature. The test checks B's `acks_sent`
   instead of B's drop log. The stock receivers' checks are unchanged.
5. **Two M2 tests wait for the hello phase to end against a stock peer.**
   `forged-icmp` waits for Stock and then counts the `path` lines after the
   forged ICMP, not since start, because E now moves to LOW for the hello
   phase.

## An intermittent lifecycle sweep correction

One run of the M2 netns regression failed
`NetnsEngine.w1.kernel.roam.stock_initiates`: `lifecycle_sweep_correction`
3.6 s after the roam, which asserts in debug builds. A compile was loading
the machine at the time. It did not come back in 26 reruns (6 idle and 10
under CPU load on M2, and 10 under load on the pre-M2 engine).

The likely window: `sweep()` compares the armed deadline with a fresh
`step()` at the `now` sampled when `advance()` began. Meanwhile workers keep
writing activity ticks, so anything that delays the sweep makes it more
likely to read a tick after `now`. M2 put the once-a-second route lookups
(netlink round trips) just before the sweep in `on_stats`; they now run
after it. The window itself predates Feature 6 (Feature 3 §6.3) and is left
for the owner. **Found and fixed later, in 0075:** a sweep that reads a tick
a worker stored before taking its wake bit.

## Open for M5

- **Settle time.** `connected` usually arrives before the staged packets
  have gone out, so `last_data_tx` is older than the hello phase. The
  driver then waits for its 1 s poll, so settling takes about 1 s plus two
  round trips, against §11's "2 round trips after the first data". A fix
  is to evaluate the peer on the first `wake_tx` activity event, or to
  poll at 100 ms while waiting; both change the model's timer (Assumption).

## Tests

- **Unit.**
  - `PathDriverTest`: two drivers back to back over a stand-in path. It
    settles within 8 bytes for paths of 1420, 1400, 1340 and 1290. A
    1000-byte path gives Small with E 1280. A clean path settles in two
    round trips. A stock peer gets exactly 3 hellos and then Stock. Off
    sends nothing. Disable cancels the timer. Acks are limited 10 + 1.
  - Session: `ControlPlaintextIsReturnedWhole`. Config: `PathMtu`.
  - Fuzz: `data_fuzz`'s oracle expects `control` for `0xF1`.
- **netns** (`run.sh`, new router harness: A, R1, R2 and B; the R1-R2 link
  has the path MTU; both routers drop ICMP, and for IPv6 everything but
  neighbour discovery):
  - `NetnsMtu.w{1,2,4}.path-{1500,1492,1400,1340}-4` and
    `path-{1500,1492,1400}-6` (test 1): both ends settle at E to within 8
    bytes; 3 s of bulk TCP each way; no outer fragment after settling.
  - `NetnsMtu.w2.small` (test 4): IPv4 path of 1300; both ends Small with
    E 1280; 1280-byte inner IPv6 pings with DF set and bulk TCP get
    through.
  - `NetnsMtu.w2.loss` (test 6): 5% netem loss each way on the 1400 link;
    E still 1340.
  - `NetnsMtu.w2.{kernel,wggo}.stock` (test 8): at most 3 hellos, Stock,
    one handshake, E the TUN MTU.
