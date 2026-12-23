# 0019: Feature 2 M0, the program shell and the release audit

**Status:** decided for M0. The test-hook layout and the CF-1 method are
owner decisions (2026-12-03). The rest are choices the document leaves
open.
**Date:** 2026-12-03

## Context

Feature 2 M0 delivers the `styx-engine` program shell (main, arguments,
exit codes, single-instance lock, `signalfd`, `sd_notify`, the `os`
layer), the split into `styx-engine` and `styx-engine-testhooks`, the
`styx_testing` and `styx_test_hooks` libraries, the CMake guards, the
`release-audit` tests and the carry-forward update. This record covers
where the implementation departs from the document, and why.

## Owner decisions

### Test hooks live under `tests/`, not `src/`

§10 and §11 put the hooks program in `src/styx-engine-testhooks/`, and
have the `release` preset force `STYX_NETNS_TEST_HOOKS` off in
`CMakePresets.json`. Both conflict with decision 0016's guard,
`NetnsPeer.TestHooksOnlyInTests`. That guard fails if any file under
`src/` or `cmake/`, or the top-level `CMakeLists.txt` or
`CMakePresets.json`, names `STYX_NETNS_TEST_HOOKS` or `test-ephemeral`.
The document also says never to weaken a feature 1 test.

The owner kept the guard unchanged. Instead:

- The program, its `styx_test_hooks` library and the
  `STYX_NETNS_TEST_HOOKS` option are in `tests/engine-testhooks/`.
- The option defaults to on exactly when `STYX_NETNS_TESTS` is on (the
  `netns` preset), so no preset needs to name it.
- Instead of the `release` preset forcing the option off, configuration
  **fails** if the option is on in a `Release` or `MinSizeRel` build.
  An explicit `-D` cannot override that, while a preset value can be
  overridden.
- `RelWithDebInfo` (the sanitizer presets) is allowed, so later
  milestones can run the hooks under ASan and TSan. (The netns peer's own
  rule, decision 0016, also refuses `RelWithDebInfo`; its tests need
  nothing else.)
- `styx_testing` (`DeterministicRandom`) is test support, so it is in
  `tests/testing/` too.

### CF-1: seccomp, plus an empty netns when possible

§10 says to run the release binary with `--test-ephemeral` in an empty
network namespace, and check that it never opens a socket or TUN device.
A namespace alone cannot show that: a socket opened and closed leaves
nothing to observe afterwards. And it needs root or user namespaces,
which the default `ctest` run and the release-audit job do not
guarantee.

`tests/release/seccomp_exec.cpp` runs the binary under a seccomp filter
that kills the process on:

- `socket`, `socketpair` and (on i386) `socketcall`;
- `io_uring_setup`, because io_uring can create sockets without
  `socket()` (owner addition);
- `ioctl` with `TUNSETIFF` or `TUNSETQUEUE`, which create a TUN device
  or attach to one.

It also kills any call made through another ABI (a foreign audit arch,
or x32 on x86-64). An exit status of 2 with the usage message, and no
SIGSYS, shows that none of those calls was attempted.

Before that, the launcher enters an empty network namespace (a new user
and network namespace, or a plain network namespace as root) and logs
the result and the interfaces it sees. Locally, and on CI runners that
allow user namespaces, that is `lo` only. Where it cannot (for example
in a Docker container with the default seccomp profile), it logs that
and the filter still applies.

Controls show the filter works:

- `ReleaseAudit.SeccompControl.<call>` runs a probe that makes each
  forbidden call, and must see it killed.
- `.none` makes no forbidden call, and must run normally.

During development, an engine build that called `sd_notify` (one
`socket()`) before parsing its arguments failed
`ReleaseAudit.RejectsTestEphemeral` with SIGSYS, as intended.

*Added 2026-12-04:* the revised Feature 2 document (§10.1, §13) places
the launcher in `tools/seccomp-launcher/`. It stays in `tests/release/`
(`seccomp_exec.cpp`, probe `seccomp_probe.cpp`), next to the tests that
use it and built only by the test tree, so it can never be installed or
linked into an engine target. It meets §10.1 otherwise; its filter also
kills `TUNSETQUEUE`, one more than §10.1 lists.

## Other choices

- **`$RUNTIME_DIRECTORY` for the lock.** §8.1 names
  `/run/styx/engine.lock`. systemd's `RuntimeDirectory=styx` (§8.4) sets
  `$RUNTIME_DIRECTORY=/run/styx`. The engine uses that variable, or
  `/run/styx` when it is not set, and creates the directory with mode
  0700 if it is missing (idempotent). The process tests then need no
  root. No new command-line option was added.
- **Exit code 1** for a failed startup step (lock directory, `signalfd`,
  `sd_notify`). §8.2 defines only 0 and 2 and says that anything else is
  a crash. M4's gate expects "exit code 1 or 2", so 1 is what a failed
  step returns. A held lock is 2, as §8.1 says.
- **`READY=1` failure is fatal** (exit 1). If `$NOTIFY_SOCKET` is set
  but the datagram cannot be sent, systemd would wait for a readiness
  that never comes. Failing loudly beats a unit stuck in "activating"
  (docs/ENGINEERING.md, reliability: never fail silently).
- **`SystemRandom` stays in `styx::session`.** §11 lists
  `src/styx/os/system_random`. CF-3 names `session::SystemRandom`, and
  feature 1's code and tests use it. Moving it is a refactor of feature 1
  that M0 does not need. `engine::Random` (`src/styx/engine/random.hpp`)
  is an alias for it.
- **The alias does not depend on the hooks option.** §10 has
  `engine::Random` be "`SystemRandom` unless the hooks option is on".
  With the hooks under `tests/`, nothing in `src/` can test the option
  (decision 0016's guard). So the alias is always `SystemRandom`, and
  `engine::run()` takes the random source as a parameter.
  `styx-engine`'s `main` passes `engine::Random`. Only the testhooks
  program passes its own source. A `static_assert` checks the alias in
  every configuration.
- **Hook options are stripped, not parsed.** `styx-engine-testhooks`
  removes its options from `argv` and calls the same `engine::run()`. So
  the engine's parser, the one in the release binary, has no branch for
  any hook, in any build.
- **Config not read yet.** `--config PATH` is required now, so the
  command line will not change in M3. The file itself (§9.1, step 4) is
  read from M3.
- **The link guard walks the whole closure.**
  `cmake/StyxEngineGuards.cmake` follows `LINK_LIBRARIES` and
  `INTERFACE_LINK_LIBRARIES` from `styx-engine`, resolves aliases, and
  fails on `styx_testing` or `styx_test_hooks`. It runs deferred to the
  end of configuration. It also fails on any generator expression it
  cannot follow, rather than skipping it. A probe target linking
  `styx_testing` through `styx::engine` must be caught, or configuration
  fails, so the guard cannot pass vacuously.
- **The denylist** (`tests/release/hook-denylist.txt`) is the union of
  CF-2's list and §10's: `test-ephemeral`, `test_ephemeral`,
  `fix_next_ephemeral`, `STYX_NETNS_TEST_HOOKS`, `TestRandom`,
  `testhooks`, `styx_test_hooks`, `EphemeralRandom`,
  `DeterministicRandom` and `styx_testing`.
  - The scan covers `strings -a`, `nm -C` and `nm -C -D`.
  - It fails on a binary without a symbol table, where the scan would
    pass vacuously.
  - A fixture binary containing every entry must be fully found.
- **The `clang-tidy` job builds with `-DSTYX_NETNS_TEST_HOOKS=ON`**, so
  the testhooks sources are in its compile database and are linted.
- **`EngineTesthooks.AcceptsTestEphemeral`** checks that the hooks
  program accepts the option and otherwise behaves as `styx-engine`. It
  needs no root, but carries the `netns` label because only the `netns`
  preset builds the program in CI.

## Not covered by M0

The systemd unit (§8.4, M4), the config file (§9.1, M3), and every
startup step from 6 to 9. Feature 2's document and this record were
written for branch `feature-02-runtime-skeleton` (the document says
`feature2`). The owner named the branch.
