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

## CI split

Features 5 and 6 doubled the netns set (140 tests, 17 slow, 24 lifecycle).
Local serial times: fast set 32 min under resource locks plus 22 min that
can overlap; slow set 43 min; lifecycle 66 min. The 40-minute jobs would
time out, so CI runs four split presets instead of `netns` and
`netns-slow`, which stay for local use:

| Preset | Tests | Local serial | CI limit |
|---|---|---|---|
| netns-core | 64 (Netns, NetnsEngine, NetnsLifecycle) | about 32 min | 60 min |
| netns-pipeline | 76 (NetnsMtu, NetnsPipeline, NetnsSteal) | about 23 min | 50 min |
| netns-slow-engine | 8 | 21 min | 45 min |
| netns-slow-pipeline | 9 | 23 min | 45 min |
| netns-lifecycle | 24 | 66 min | 100 min (unchanged) |

The split covers every test once (64 + 76 = 140, 8 + 9 = 17); no test
is dropped or changed. The netns job also installs iperf3 and ethtool (steal
and GRO runs) and tcpdump (path MTU runs).
