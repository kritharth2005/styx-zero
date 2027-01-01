# Requirements carried forward to features not yet designed

The engineering rules (`docs/ENGINEERING.md`) allow a specification only for the current feature. Requirements
decided now for a later feature go here instead, with the feature that
must meet them and where they came from. Whoever writes that feature's
document copies each item into its done-when (or spec) and then marks it
**moved** here with the document's path. An item is never dropped
silently: removing one needs the owner's decision, recorded in
`docs/decisions/`.

## Feature 2: engine runtime skeleton (re-checked in feature 9)

From decision 0016 ("The ephemeral-injection flag stays out of
production"), owner decision 2026-12-01. Feature 2 is where `styx-engine`
is first built; feature 9 re-checks the items when the control socket adds
command-line or socket inputs.

| # | Done-when item | Status |
|---|---|---|
| CF-1 | The release `styx-engine` binary rejects `--test-ephemeral` as an unknown option (or has no such option at all), checked by a test against the release build. | closed by feature 2 M0: `ReleaseAudit.RejectsTestEphemeral` (seccomp, decision 0019) and `ArgsTest.UnknownOptionsAreRefused` |
| CF-2 | The release `styx-engine` binary contains none of the netns test-hook strings (`test-ephemeral`, `test_ephemeral`, `fix_next_ephemeral`, `TestRandom`, `STYX_NETNS_TEST_HOOKS`), checked by a test on the binary's bytes, as `tests/netns/check_no_test_hooks.cmake` does for `styx_netns_peer`. | closed by feature 2 M0: `ReleaseAudit.NoHookNamesInEngine` against `tests/release/hook-denylist.txt`, control `ReleaseAudit.DenylistFindsFixture` |
| CF-3 | `styx-engine` can only be built with the system random source (`session::SystemRandom`): no build option, flag or configuration selects another `RandomSource`, and a test proves it. | closed by feature 2 M0: `ReleaseAuditRandom.EngineRandomIsSystemRandom` (static_assert), `DeterministicRandom` on the denylist, and the link guard in `cmake/StyxEngineGuards.cmake` |

**Moved** to `docs/features/02-engine-runtime-skeleton.md` §10 and closed
there by M0 (label `release-audit`, CI job `release-audit`; decision
0019). Re-checked when feature 9 adds the control socket.

Existing guards these build on: `NetnsPeer.TestHooksOnlyInTests` (no file
under `src/`, `cmake/` or the top-level CMake files may name the hook) and
`NetnsPeer.TestHooksAbsentWithoutNetnsTests` (decision 0016).

## Feature 4: data-plane I/O

From decision 0029 ("Feature 2's per-packet budget, and the 50-cycle
target moved to Feature 4"), owner decision 2026-12-06.

| # | Done-when item | Status |
|---|---|---|
| CF-4 | What Features 2 and 4 add per packet on a worker, system calls excluded, is under 50 cycles, measured as in decision 0027 (W = 1, mains power, one unpaced flow, Release engine, median of five profile-only `run.sh baseline` runs, Feature 2's total as `baseline_report.py` counts it, plus Feature 4's own code). Feature 2 left 79 cycles on send and 154 on receive; 58 of the receive cycles follow the per-packet TUN `write()` that Feature 4 replaces. Candidates from decision 0027, none measured: activity ticks and counters once per batch instead of per packet; the peer-owner check once per peer per batch; frees returned to the pool in batches; on send, an allowed-IPs structure that does not scan every prefix (18 cycles for 2 prefixes today). | **moved** to `docs/features/05-crypto-pipeline-and-peer-index.md` §14 (Feature 4 missed it, decision 0047) |
| CF-5 | The per-socket kernel drop count from decision 0028 survives Feature 4's I/O rewrite (GRO, batching, any new socket set-up). The same counter (`socket_drops=` per worker and in the total summary), the same `warning what=udp_socket_drops` line, and `NetnsEngine.w2.kernel.socket-drops` still passing, unweakened. From decision 0028, owner decision 2026-12-06. | open |
| CF-6 | Each worker socket's receive buffer size is configurable, set with `SO_RCVBUFFORCE` so `net.core.rmem_max` does not cap it. Its default is measured, not guessed, and sized only after batched I/O lands: today's 4 MiB request (`udp_buffer_bytes` in `src/styx/engine/startup.cpp`, about 3,600 datagrams of truesize) overflowed under a single TCP flow (decision 0027). There is no sender pushback: UDP has no such mechanism, so a full buffer is handled by its size and by CF-5's counting, not by slowing the peer. From decision 0028, owner decision 2026-12-06. | open |
