# 0077: Defaults for publishing Features 5 and 6

**Status:** owner decision 2027-01-01, with publishing Features 5 and 6.

The owner took the recommended defaults from the review of 0074 to 0076:

| Item | Default |
|---|---|
| Path MTU probing | on by default between Styx peers (`PathMtu = off` turns it off per peer) |
| Verify interval | 30 s while data flows (Feature 6 §6) |
| Interface MTU | 1420 |
| DF on outer packets | clear (0066) |
| `ptb-flood` test | paced at 50 000 datagrams a second (0071) |
| RCU read hold | no limit: longest measured 190 ms at W = 2 and 231 ms at W = 4 (2026-12-31, three saturating peers on one owner, push active) |
| CF-4 caps, W = 1 and 2 | 175 receive / 115 send, as before (0064) |
| CF-4 caps, W = 4 | 190 receive / 130 send |

All but the W = 4 caps are what the code already does; no code changes.

## Why the W = 4 caps move

Every build misses 175 / 115 at W = 4, Feature 5 included: the clean
alternating run in 0075 measured 184.5 / 128.4 for F5 and 183.6 / 126.4
for F6 with the path cache. The extra cost is the handoff between four
workers on one flow, not Feature 6. 190 / 130 leaves about 3% over those
medians. W = 1 and 2 keep 175 / 115.

Nothing in the test suite encodes these caps; they are targets checked by
hand from the `m5-gro` profile (Feature 5 §11, Feature 6 §11).
