# 0017: The rekey test judges loss around the switch against the background

**Status:** accepted by the owner, 2026-12-03, with the strict mode below.
Follows the first CI run of the netns job. Amends decision 0016's
"Calibration, then 80%".
**Date:** 2026-12-03

## Context

The first GitHub Actions run of the `netns` job (2-vCPU `ubuntu-24.04`,
kernel 7.0.0-1020-azure, all 17 cases, `ctest -j 8`) failed one case:
`Netns.wggo.rekey.styx_initiates`. It passes locally, and its mirror
`wggo.rekey.stock_initiates` passed in the same run.

From that run's log:

| | |
|---|---|
| Calibration | 1k, 2k, 5k, 10k pps clean; 20k lost 45% (A→B) and 39% (B→A) |
| Main stream | 8,000 pps (80% of 10k) both ways for 117 s, 936,000 packets each |
| A→B (Styx → wireguard-go) | 6,272 lost (0.67%) in 620 runs, the longest 48 |
| B→A (wireguard-go → Styx) | 5,269 lost (0.56%) in 65 runs: 287, 223, 215, 213 and 199 at seq 685,321 |
| Styx events | `rekey-wanted` t=538.061, `initiation-sent` 538.062, `established` 539.453 (1.39 s later), confirmation keepalive 539.453 |
| wireguard-go | received the initiation and sent the response in the same second (03:45:09); confirmation received 03:45:10 |

The test failed because it allowed no loss at all, anywhere in the stream.

## Was the 199-packet gap the rekey?

**Not shown, and probably not.** Three findings:

**1. Where the gap falls.** The log has wall-clock seconds for run.sh lines
and monotonic seconds for Styx events. The main stream's sender started
between t=451.4 and t=453.4: `ready` (t=418.054) was logged during
03:43:09, and the main stream started 0.3 s after the `calibrated` line,
logged during 03:43:43. Seq 685,321 at 8 kpps is 85.67 s into the stream,
so the gap was sent between t=537.0 and t=539.1. That brackets `rekey-wanted`
and the initiation (538.06). It excludes `established` (539.45), the
moment Styx switched keypairs: that would need a start at t=453.8. So the
burst lines up with Styx *sending* an initiation, not with the key switch.

**2. The key-switch path has no way to drop these packets.** When Styx
initiates against wireguard-go (`src/styx/session/sessions.cpp`):

- *Before the response:* `create_initiation` installs nothing. The current
  keypair, 120 s old, still sends (`encrypt` refuses only at
  REJECT_AFTER_TIME, 180 s) and still receives. Nothing is queued and
  nothing is dropped; the peer's `queue_` only fills when `encrypt`
  returns `no_usable_keypair`.
- *At `established`:* `install` with `we_initiated` makes the new keypair
  current and the old one previous, in one CAS. It retires only the old
  *previous*, which is empty during the first rekey. The old keypair's
  index stays bound, so wireguard-go's packets still in flight under it
  decrypt (§6.1 step 3, invariant 4).
- *wireguard-go's side:* as responder it puts the new keypair in `next`
  and keeps sending under `current` until Styx's first packet under the
  new one (the confirmation keepalive, sent in the same millisecond)
  arrives. No old-keypair state is dropped either (`BeginSymmetricSession`
  clears only `previous`).
- A dropped packet under any of these would show as a Styx counter:
  `rx_drop_unknown_index`, `rx_drop_expired`, `rx_drop_auth_failed`
  (auth failures already fail every case), or `queue_full_drop`. The CI
  log has none of them, but only because the run ended before Styx wrote
  its summary: `fail()` printed the log without stopping Styx. That is
  fixed below.

**3. The runner was saturated, not the switch.** Three signs:

- The handshake took 1.39 s; locally it takes 3.0 to 3.5 ms (0016's
  results table). The peer reads handshake and data messages from one UDP
  socket, so the response waited behind about 1.4 s of data, about 11,000
  datagrams at 8 kpps.
- A 32 MiB receive queue (16 MiB requested with SO_RCVBUFFORCE, which the
  kernel doubles) holds that many. When it is full, every arriving
  datagram is dropped. That fits the B→A loss all through the stream, but
  the log has no socket drop counter to confirm it.
- The burst at the rekey (199 packets, 25 ms) is the fifth longest of 65.
  The four longer ones (287, 223, 215, 213) are 4 to 23 s *after* the
  rekey, on a keypair that was by then 4 to 23 s old.

A plausible link to the rekey is CPU, not keys. On a runner already
saturated, wireguard-go's handshake worker computes the response (three
X25519 operations in Go) on one of two vCPUs. That can stall delivery to
Styx for tens of milliseconds, as other stalls in the run did with no
handshake.

The harness's single socket for handshake and data is test-only. The
engine keeps them apart (invariant 5, features 3 and 4).

**Not reproduced locally**, on 2 CPUs with and without load: see "Local
runs" below.

## Decision

1. **Half the calibrated rate, not 80%** (owner). 80% of a 3-second
   loss-free rate did not hold for 117 s on a loaded 2-vCPU runner, where
   loss built up without the rekey (above). Half leaves room for the CI
   runner's load, wireguard-go's goroutines and a handshake on the same
   CPUs.
2. **Loss counts only around the rekey, compared with the stream's own
   background** (owner). `tests/netns/rekey_window.py` decides, per
   direction:
   - **The window:** every sequence number whose send time can fall from
     3 s before the rekey's first event to 2 s after its last. With Styx
     initiating, those events are `rekey-wanted` and the last
     `established`. With the stock peer initiating, they are the second
     `responded` and the second `promoted`.
     - The 3 s before cover packets that were sent before the handshake
       but still sit in a socket or TUN queue when the keypairs change.
       The failing run's queue was 1.4 s deep.
     - The 2 s after cover the stock peer's own switch.
     - Sequence numbers map to time through the sender's schedule (start +
       n / rate on CLOCK_MONOTONIC, the clock of the peer's `t=` lines).
       The window is widened by the sender's worst lateness (`max_late_ms`).
   - **The background:** sliding windows of the same length (step a
     quarter of it) over the rest of the stream.
   - **Fail** if the rekey window lost a packet and lost more than every
     background window. When the background is clean, the normal case at
     half rate, this is the old rule: any loss around the rekey fails.
   - **Why the worst window and not a rate:** loss on a loaded runner
     comes in bursts, so a per-packet (binomial) model would flag ordinary
     bursts. Comparing with windows from the stream itself uses the
     stream's own burst sizes. If the rekey window were just another
     window, it would be the strict worst of N + 1 non-overlapping ones
     with probability at most 1 / (N + 1). Overlapping windows only raise
     the maximum. A window is about 5 s (5 s of margin plus the handshake,
     a few ms locally) in a stream of about 112 s. That gives about 22
     non-overlapping windows (79 sliding ones in the local runs): a false
     failure in at most about 4% of the runs *whose background loses
     packets*, and in none of the clean ones. A failure is investigated,
     not retried (0016), so if this rate shows up in practice, it is
     evidence to act on.
   - **Liveness, not a threshold:** the stream must run at least 1 s past
     the window, and no second's worth of consecutive packets after the
     window may be missing. Without this, a rekey that broke the tunnel
     for good would pass: its loss would hide in a background made of the
     dead stream after it.
   - **Still strict:** any duplicate delivered fails, as before.
     Independently of loss rates, so does any data packet Styx dropped
     for a keypair reason (`unknown_index`, `expired`, `auth_failed`) or
     for a full send queue. Those counters are where a switch bug would
     show.
3. **The loss threshold is not raised.** The verdict has no tunable
   fraction. The only constants are the window margins, justified above.

Diagnostics added for the next failure:

- `styx_netns_stream send` prints `start=` (monotonic) and `max_late_ms=`.
  `recv --gaps FILE` writes every run of missing sequence numbers, not
  only the five longest.
- `styx_netns_peer` logs the first three drops of each kind with their time
  (`t=… drop what=rx_drop_unknown_index n=1`). It logs the kind only,
  never the packet.
- `run.sh` logs the sequence number of each rekey event in both directions
  (`… event rekey-wanted t=… seq=…`) and the window's loss against the
  background.
- `fail()` stops Styx before printing its log, so the summary and its
  counters are always there.
- `rekey_window.py` has unit tests (`NetnsTools.RekeyWindow`, no root, every
  preset).

## Strict where the machine is quiet (owner decision 2026-12-03)

The windowed rule is for shared CI runners. On a quiet machine, §10.4
stays as written. `STYX_REKEY_STRICT` (read by `tests/netns/run.sh`)
chooses:

- **`1`, the default:** zero loss anywhere in the main stream, as before
  this decision. Local runs (`tools/ci/run-local.sh netns`, or `ctest
  --preset netns` by hand) get it without setting anything. The window
  analysis still runs and is logged, and duplicates and Styx keypair
  drops still fail. Only the verdict on loss differs.
- **`0`:** the windowed rule above. CI's `netns` job sets it on its
  `ctest` line (`.github/workflows/ci.yml`). The variable crosses `sudo`
  as an argument to `env`, because `sudo` drops the caller's environment.
- **Any other value** stops the test with exit 2. A typo never picks a
  rule silently.

Both modes stream at half the calibrated rate. The default lives in
`run.sh`, not in the `netns` CMake preset: a preset's `environment` would
override CI's `STYX_REKEY_STRICT=0`, and presets have no "unless already
set". The log names the rule in force (`loss rule: strict …` or
`windowed …`).

## What §10.4 now means

§10.4 asks for "zero packet loss across the switch". In CI (`STYX_REKEY_STRICT=0`) these tests now show:

- zero keypair-caused drops at Styx;
- no loss around the switch beyond what the same stream loses anywhere
  else;
- strict zero loss whenever the stream is otherwise clean.

They do not show zero loss on the wire when the runner itself loses
packets. Locally (the strict default) they show zero loss anywhere in the
stream, as before. Neither mode runs at true saturation (decision 0016).

## Local runs

(2 CPUs: `docker run --privileged --cpuset-cpus=2,3`, one P-core and its
hyperthread on the i7-12700H, like a 2-vCPU Azure runner.)

Five runs of the `wggo.rekey` cases with this change, all passing. Two
busy loops on the same two CPUs stand in for a loaded runner. "80%" runs
the old rate, patched in for the run only.

| Run | Calibrated | Stream | Rekey: `rekey-wanted` → `established` (or responded → promoted) | Lost in window / background | Styx drops |
|---|---|---|---|---|---|
| styx, 80% | 20k | 16k pps, 1.79 M each way | 2.7 ms | 0 / 0 | none |
| styx, 50% | 20k | 10k pps, 1.12 M | 1.7 ms | 0 / 0 | none |
| stock, 50% | 20k | 10k pps, 1.12 M | 0.5 ms | 0 / 0 | none |
| styx, 80%, loaded | 5k | 4k pps, 0.50 M | 2.6 ms | 0 / 0 | none |
| styx, 50%, loaded | 10k | 5k pps, 0.59 M | 6.2 ms | 0 / 0 | none |

**The CI failure did not reproduce.** No local run lost a packet anywhere
in the main stream. No local handshake took more than 6.2 ms, against
1.39 s on the runner. With load, calibration settled lower, as it should,
and the stream at that rate stayed clean. The local runs do not have the
runner's slower vCPUs, its neighbours, or the other netns cases that
`ctest -j 8` runs alongside. The cause of the runner's background loss is
therefore not established. What the runs do show: the switch path drops
nothing, with sequence numbers logged at each event (for example, the
loaded 50% run's B→A switch at seq 431,879, inside a clean window of 25,053
packets).

The next CI run settles the question either way. If the runner is still
lossy, the log will carry Styx's drop counters and timed drop events, the
sequence number of every rekey event in both directions, and the window
against the background.

## Consequences

- If the background is lossy, a rekey that loses no more than the worst
  background burst passes. A real switch bug that drops that little (one
  window's worth, under the old keypair) would still show in Styx's drop
  counters. The exception is a drop on the stock side, which the stream
  sees but cannot attribute.
- The rekey cases still take about 155 s each and still hold the
  `RESOURCE_LOCK`.
- 0016's "Flakes are investigated, not retried" is followed: this record is
  the investigation of the first such failure.
