# 0070: Feature 6 M1, the exact rules of the path MTU automaton

**Status:** decided 2026-12-31 while the owner was away (overnight queue:
"go with what you feel is best"). Listed for review. Code
`src/styx/pmtu/automaton.{hpp,cpp}`; model `tools/pmtu-model/model.py`.

§6 leaves some details open. These are the choices both the C++ and the
model follow; the differential test checks they agree step by step.

## Inputs and outputs

- Inputs: `configure` (PathMtu auto or off, `HIGH`, `LOW`), `connected`
  (the peer's session came up, from Feature 3's `up` event), `restart`
  (§6's restart causes, with the new `HIGH` and `LOW`), `disable`
  (Feature 3 Disabled), `ack` (token and size from a valid §5 ack), and
  `deadline`. Each step also gets a fresh random 64-bit value, used as the
  token if the step sends a request, so traces replay exactly.
- Observed: whether a confirmed session exists, and the time of the last
  data packet sent to the peer.
- Actions: send a hello, send a probe of a size, publish `(E, probing)`,
  count a probe, a loss or a black hole, and log the new phase.

## Rules

1. At most one request is outstanding. Every try gets a new token; only an
   ack with the latest token and the same size counts. Earlier tries' acks
   are stale and ignored, so the round trip is measured on the try that was
   answered.
2. A hello is sent only once `session` holds and data was sent at or after
   the moment `Hello` was entered. Until then the automaton polls once a
   second (control thread only, no wake-up of anything else).
3. Timeout: `max(1 s, 2 × the hello's round trip)`; 1 s for the hello
   itself. Three tries per size.
4. Search: `HIGH`; if it fails, `LOW`; if `LOW` fails (or `LOW = HIGH`),
   `Small`. After one success below a failure, bisect `lo + (hi - lo) / 2`
   until `hi - lo < 8`, then `Settled` at `lo`.
5. `probing` (§4's second column) is true in `Hello`, and in `Search` while
   nothing is confirmed in this generation. A raise search keeps the
   confirmed size and is not "probing", so PTBs continue during it.
   Changed by 0071: also true in `Off` and `Stock`, where E is only the
   local link's HIGH.
6. Published `E`: `HIGH` in `Off` and `Stock`; `LOW` in `Hello`, `Small`
   and an unconfirmed `Search`; the confirmed size otherwise.
7. Verify: every 30 s in `Settled`, if data was sent in the last 30 s,
   probe the current size. Three losses: count a black hole, `g++`,
   `Hello` (rule 2 applies again).
8. Raise: every 600 s in `Settled` below `HIGH`, if data was sent in the
   last 600 s, a `Search` with `lo` kept and `hi` forgotten. It cannot end
   in `Small`.
9. `Small` retries by entering `Hello` after 600 s.
10. `connected` restarts only `Off` (auto) and `Stock`. A rekey brings no
    `connected` and changes nothing.
11. `restart` updates `HIGH` and `LOW`; outside `Off` it enters `Hello`
    with `g++`. `disable` enters `Off` with `g++`; a later `connected`
    starts again.
12. Deadlines: the poll while waiting, the request's timeout, and while
    nothing is outstanding the verify, raise or retry time. A verify or
    raise that falls due during a request waits for it to finish.

## Counting

- `pmtu_probes`: every probe sent (not hellos).
- `pmtu_probe_losses`: every probe try that timed out.
- `pmtu_blackholes`: each verify that failed three times.

## Tests

- Scripted cases at real sizes: no hello before data, a clean path settles
  2 round trips after the first data (§11), bisection lands within 8 bytes,
  3 lost hellos mean `Stock`, a path below `LOW` is `Small` and retried,
  verify loss restarts, no verify while idle, raise finds a grown path,
  stale and duplicate acks are ignored, disable, off mode, rekey vs roam.
- Simulated paths (3,000 seeds in the unit test, 2,000 written for the
  differential test): sizes scaled down (HIGH 24 to 63, LOW 32), random
  path MTU, loss from none to 1 in 2, late acks (reordered and stale),
  duplicates, wrong tokens, restarts, silent path changes, idle periods,
  disable. Properties: E never above HIGH; once Settled, E is a size a
  valid ack confirmed in this generation; no request before data or after
  Disable; every search ends; no deadline in the past.
