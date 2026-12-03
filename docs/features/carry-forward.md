# Requirements carried forward to features not yet designed

CLAUDE.md allows a document only for the current feature. Requirements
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
