# 0057: Feature 5 M1b, the inner-packet restructure, and the CF-4 target

**Status:** M1b code complete, 2026-12-25. **CF-4 target decided:** on
2026-12-25 the owner chose option (a): receive at most 157 and send at most
86, plus the measured handoff cost, capped at 165 / 95.

## What changed

| Item (spec M1b) | Where | What it does |
|---|---|---|
| Segmenter header templates | `io/segmenter.cpp` (`TcpRun`, `write_run_segment`) | Middle segments of a TCP GSO packet copy a prebuilt 120-byte header and patch id, seq and two checksums from precomputed sums |
| One inner parse per run | `Wire.3d` `InnerIpv4TcpRun` / `InnerIpv6TcpRun`, `io/headers.cpp` (`run_of`, `parse_in_run`), `engine/worker.cpp` | After a full parse, the next packet of the same shape gets one generated validator that only checks the fields a run may change; on failure it falls back to `parse_inner` |
| Coalescer on the run | `io/coalescer.cpp` | Merge checks compare TCP options word-wise and the per-packet helpers are inlined; no separate run API (below) |
| 0054 fix: RCU asserts | `session/rcu.hpp` | `in_rcu_read_section()` reads a thread-local depth that `RcuReadLock` keeps, instead of calling liburcu |
| 0054 fix: GRO copy | `engine/worker.cpp` `on_gro_message` | Only the datagram that straddles the Small buffer is copied; the rest is served from Large. `held_` grows to `2 * batch` (two buffers a receive) |

**Invariant 7 still holds:** the run check is an EverParse entrypoint,
regenerated with `tools/regen/proto-validators.sh` and verified. Nothing
reads inner bytes outside a generated validator.

## Equivalence (behaviour byte-identical)

- Feature 4 vectors, the reference model and the round-trip test pass
  unchanged.
- `Segmenter.RandomSuperPacketsSplitPerSection32` (300 random packets per
  checksum kernel, three chunkings) checks every header field, both
  checksums and the joined payload of every segment. The template path
  serves the middle segments of these cases.
- `InnerHeaders.RunParseMatchesParseInner`: 20,000 random TCP packets.
  The run parse must accept exactly when its preconditions hold, and its
  result must equal `parse_inner`'s field for field.
- New fuzz target `fuzz_io_run` (variant 7) runs the same oracle. It
  passes in the fuzz preset.
- All presets pass: debug, release, asan and tsan on GCC 13 and Clang 19,
  and i386. netns is 61/63 in the full run, and both failures pass alone
  (load flake, plus `ethtool` missing from the image).

## Measurement (E3 shape, veth, W = 1, mains, release)

Both engines were run on the same day on the same machine. The pre-M1b
engine is commit f8d8986, built in a temporary worktree.

| cycles/packet | pre-M1b (3 runs, median) | M1b (5 runs, median) | change |
|---|---|---|---|
| CF-4 receive | 158.9 | **149.5** | −9 |
| CF-4 send | 97.7 | **81.6** | −16 |
| inner validators, receive (outside CF-4) | 81 | 58 | −23 |
| inner validators, send (outside CF-4) | 3.9 | 3.4 | 0 |
| liburcu, receive (in CF-4) | 7.2 | 0.2 | −7 |
| session, proto, receive (outside CF-4) | 151 | 145 | −6 |

The M1b run spread is 147 to 166 on receive and 79 to 91 on send. 0054's
older E3 runs (161.8 / 98.9) agree with today's pre-M1b runs.

**Category shift, stated honestly:**
- The RCU check moved from liburcu (inside CF-4) to inline session code
  (outside it). Session code did not grow, so this is a real removal and
  not a relabelling.
- Moving the inner parse into the run validator moves cycles from `io`
  (in CF-4) to validators (outside it). That is why the validator row is
  reported too: the receive total of both falls by about 30, not 9.

**What did not move.** On receive, the coalescer is still about 50
(`offer` 46 with its helpers now inlined, plus `write_entry` 5), and
`on_data` is about 40. A run-level merge API would save calls but not the
per-packet comparisons, which must stay to keep behaviour identical. I did
not build it. The remaining levers are the ones in §14: memoising the source
per drain, merged `sendmmsg`, and run commit.

The virtio shape (~2.5 datagrams per GRO receive) needs the VM lab and was
not measured here. It is due in M5.

## CF-4 target (owner chose (a), 2026-12-25)

§14 now counts handoff and retirement in CF-4, and M2 and M3 add them.

- **(a) Recommended:** at W = 1, no worse than M1b plus 5%, which is
  **receive 157, send 86**. Pipeline handoff is measured in M2 and M3 and
  added on top, with a cap of **receive 165, send 95** (the same as 0046's
  small-packet limits). If the cap is missed, M5 itemises it.
- **(b)** A fixed target of receive 140, send 75 now. This needs the §14
  levers to land first, and none of them is built yet.
