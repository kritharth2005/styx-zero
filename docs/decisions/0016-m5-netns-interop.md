# 0016: M5 interop in network namespaces

**Status:** in progress (M5). All 16 scenarios pass locally in a privileged
container (two full runs); done when they pass in CI's `netns` job.
**Date:** 2026-11-30

## Context

Feature 1 M5: a test-only harness (`tests/netns/`) that drives the library
over a plain UDP socket and a TUN device in a network namespace, against the
Linux kernel WireGuard module and wireguard-go. Done when every scenario in
§10.4 passes in CI's privileged job. The owner asked on 2026-11-30 for: a
pinned wireguard-go, both directions, both sides initiating, rekey across the
120 s boundary, and full-MTU packets. Owner decisions the same day:

- **Local runs** use a privileged `styx-ci` container
  (`tools/ci/run-local.sh netns`), as the CI job does.
- **"Zero packet loss across the switch"** (§10.4) is tested with a paced,
  sequence-numbered stream at 80% of a loss-free rate measured in the same
  run, not at true saturation (see "Rekey" below).

## The harness

| File | Role |
|---|---|
| `tests/netns/peer.cpp` | `styx_netns_peer`: one Styx endpoint. One thread, one `poll()` loop over the TUN device and the UDP socket, driving `HandshakeEngine` and `SessionTable` |
| `tests/netns/stream.cpp` | `styx_netns_stream`: paced UDP stream with u64 sequence numbers; the receiver reports received, missing, duplicates and the largest gap runs |
| `tests/netns/flood.cpp` | `styx_netns_flood`: holds a stock responder under load (cookie scenario) |
| `tests/netns/run.sh` | the scenarios: two namespaces joined by a veth pair, Styx in A, the stock peer in B |
| `tests/netns/CMakeLists.txt` | 16 ctest cases, label `netns` |

**Timers are a test-only stand-in.** Feature 3 owns the timers. The harness
has the fewest it needs:
- retry the handshake after REKEY_TIMEOUT (5 s, no jitter);
- start a handshake when the library returns `rekey_wanted`, on send or on
  receive;
- the initiator's confirmation keepalive when no data is queued (§4.2);
- the passive keepalive, armed by the first unanswered data packet and
  sent 10 s later (as WireGuard: keepalives received do not arm it).

Packets read from TUN while no keypair can send are queued (at most 4,096)
and flushed on `established` or `promoted`. These are the seams of features
3 and 4; none of it is library code.

**Events, not packet contents.** The harness prints one line per event
(`established`, `responded`, `promoted`, `cookie-stored`, `rekey-wanted`,
...) with a monotonic timestamp, and counters on exit. No keys, addresses or
payloads (docs/ENGINEERING.md).

**Builds.** The three tools build with every test build, so the sanitizer,
32-bit, clang-tidy and format jobs check them. The tests themselves are
registered only with `-DSTYX_NETNS_TESTS=ON` (configure and test preset
`netns`). The default test presets exclude the `netns` label, so `ctest
--preset <x>` still needs no root.

**Lint.** `tests/netns/.clang-tidy` (approved by the owner, 2026-12-01)
inherits the root config and widens one option:
`misc-include-cleaner.IgnoreHeaders` adds the kernel's `asm/` and
`asm-generic/` UAPI headers, where `SOL_SOCKET` and `SO_RCVBUF*` are
defined; user code reaches them through `<sys/socket.h>`. Two other
include-cleaner findings (`struct iovec`, `CLOCK_REALTIME`), where tidy
names a glibc or kernel internal header, are `NOLINT`ed at the line. Output
uses `std::format` and `fputs`, not `std::print`: GCC 13, the CI floor,
has no `<print>`.

## Pins and versions

- **wireguard-go:** built from the module pinned in `tools/xcheck/go.mod`
  (`golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee`), the
  same commit the vector cross-check uses (decision 0007), verified against
  `go.sum`. Its `--version` prints `0.0.20250522`, the version string in
  that commit's `version.go`.
- **wireguard-tools:** Ubuntu 24.04's `1.0.20210914-1ubuntu4` (`wg`
  configures both stock peers). Dependency cost removed: a netlink and UAPI
  client for both implementations.
- **Kernel WireGuard:** whatever the host kernel ships; it cannot be pinned.
  Each test logs `uname -r`. Local runs: 7.2.14-arch1-1.
- **iproute2** (`ip`, `tc` netem) 6.1.0 and iputils `ping`, from Ubuntu
  24.04.
- **actions/upload-artifact:** `cf430e030ddbb5b0abf93d22962f4752f3646cd9`,
  tag v7.0.2 (owner choice 2026-12-03). Checked: `git ls-remote
  https://github.com/actions/upload-artifact refs/tags/v7.0.2` returns that
  SHA (a lightweight tag; `v7` points at the same commit). The README,
  `action.yml` and v5–v7 release notes at that commit, compared with the v4
  the step was first planned for:
  - The v4 inputs (`name`, `path`, `if-no-files-found`, `retention-days`,
    `compression-level`, `overwrite`, `include-hidden-files`) keep their
    names and defaults.
  - v7 adds `archive` (default `true`, the v4 zip behaviour), which the
    step leaves unset.
  - v6 moved to Node 24 and needs Actions Runner 2.327.1 or newer.
    GitHub-hosted `ubuntu-24.04` meets that; a self-hosted runner would
    need checking.
  - Artifacts are still immutable per name within a run, so the name
    carries `run_attempt` so a manual re-run can upload.
  - Hidden files are still excluded by default; the logs have none.

  The step uploads `build/netns/tests/netns/logs/` (STYX_NETNS_LOGS) unless
  the run was cancelled, without `*.key`, `psk` and `ephemeral`. Those are
  per-run throwaway keys, but logs carry no keys (docs/ENGINEERING.md). Without them
  the §10.1 transcript check cannot be re-run offline from the artifact.

## Scenarios

Each runs against both implementations (`kernel`, `wggo`), so 16 cases, plus
the §10.1 transcript case against the kernel (below): 17.

| §10.4 / owner item | Case | What it checks |
|---|---|---|
| handshake, data both ways, keepalive; full-MTU (owner) | `basic.styx`, `basic.stock` | handshake with a PSK; pings both ways; 1420-byte inner packets both ways with DF set, and 1421 refused; the initiator's confirmation keepalive; keepalives received (stock `persistent-keepalive 1`, enabled after the handshake); Styx's passive keepalive after 10 s |
| simultaneous initiation | `simultaneous.both` | netem adds 300 ms each way so both initiations are in flight; Styx receives one while its own is pending, then both `responded` and `established`; data both ways |
| responder under load, cookie path end to end | `cookie.styx` | stock responder under load (flood); Styx stores the cookie reply and completes with mac2 |
| | `cookie.stock` | Styx responder forced under load; the stock initiator takes Styx's cookie reply and completes with mac2 |
| wall clock stepped back one hour | `clock-back.styx` | after a handshake, Styx's wall clock steps back 3,600 s; its next initiation reports `wall_clock_behind=1` and the stock responder accepts it |
| rekey during transfer, zero loss; across 120 s (owner) | `rekey.styx`, `rekey.stock` | paced stream both ways from before 120 s to 150 s of keypair age; at least one new handshake inside the stream; every sequence number arrives exactly once in both directions; full-MTU payloads (1392 bytes of UDP) |

"Styx as initiator in one run and responder in the other" (§10.4) is the
`.styx` / `.stock` pair. `simultaneous` covers both at once.

### Rekey

Who rekeys is the keypair's initiator, at REKEY_AFTER_TIME on send:
Styx in `rekey.styx`, the stock peer in `rekey.stock`. The run uses
real time, because the stock peer's clock cannot be stepped.

**Calibration, then 80%** (owner decision; amended 2026-12-03 by decision
0017: half the calibrated rate, and loss judged only around the rekey
against the stream's own background). The first 20 to 40 s of the
keypair's life measure the highest rate, from 1k to 80k pps, at which a 3 s
stream both ways loses nothing. The main stream then runs at 80% of it
until the first keypair is 150 s old. A blocking, single-threaded harness
drops packets in socket and TUN queues at true saturation, rekey or not. At
80% of a measured loss-free rate, any loss points at the switch.

**One stream at a time.** The four rekey cases hold a CMake
`RESOURCE_LOCK`. In a run with all four concurrent, each calibrated against
the other three, and both wireguard-go cases lost about 2% of 1.79 M
packets per direction. Run alone, both are clean. That loss was CPU
contention, not the rekey. Serializing costs wall time: about 4 × 155 s
for the rekey cases. The other cases are short and run alongside them.

Results (local, 2026-11-30, i7-12700H, privileged Docker container; the
full suite twice, 16 of 16 both times, 617 s each):

| Case | Rekey at (after the first handshake) | Packets per direction | Lost / duplicated |
|---|---|---|---|
| `kernel.rekey.styx` | `rekey-wanted` 120.000 s, new keypair established 3.0 ms later | ≈1.98 M at 16k pps | 0 / 0 |
| `kernel.rekey.stock` | the kernel's initiation 120.001 s, promoted 0.3 ms after the response | ≈1.98 M at 16k pps | 0 / 0 |
| `wggo.rekey.styx` | `rekey-wanted` 119.999 s, established 3.5 ms later | ≈1.98 M at 16k pps | 0 / 0 |
| `wggo.rekey.stock` | wireguard-go's initiation 120.003 s, promoted 0.7 ms after the response | ≈1.98 M at 16k pps | 0 / 0 |

Packets are 1,392 bytes of UDP, a full 1420-byte inner packet. Calibration
settled at 20k pps (40k lost packets), so the stream ran at 16k pps, about
2 × 22 MB/s of payload. With the rekey cases run concurrently instead,
loss came from contention (above). `run.sh` now keeps its own log lines,
calibration included, with the Styx log.

### Cookie path against a stock responder

A stock responder goes under load from its own handshake queue length:
Linux at 512 queued (of 4,096), wireguard-go at 128 (of 1,024). Neither
can be forced from outside. `styx_netns_flood` sends initiations with a
valid mac1 and a random body from a second address, so they are queued and
each costs a DH. A fixed rate does not work: too slow and the responder
never goes under load; too fast and its queue fills, and it drops every
initiation, Styx's included. That was the first wireguard-go failure:
cookie stored after 5 s, then established only after 25 s. The flood
therefore adapts every 100 ms from the cookie replies it gets back: none
means not yet under load, so the rate goes up ×1.5; fewer than 90% of
those sent means the queue overflows, so it goes down ×0.8. It needs
neither the thresholds nor the target's speed, which differ between this
20-thread host and a 4-vCPU CI runner. The scenario starts Styx only once
replies arrive.

Test-only shortcut: on `cookie-stored`, the harness retries at once
instead of waiting for REKEY_TIMEOUT. The responder is still under load
then, so the retry exercises mac2 validation. Measured: `established` 1.1
ms (kernel) and 1.7 ms (wireguard-go) after `cookie-stored`, with the flood
at about 180k and 100k pps respectively.

## §10.1: a real kernel transcript against the reference (owner request 2026-12-01)

§10.1 asks for one transcript from a real WireGuard handshake, captured by
the M5 harness and cross-checked against the reference implementation, "so
the Python reference is not the only oracle". Case
`Netns.kernel.transcript.styx_initiates`:

- **Inputs the test owns:** both static keys and the PSK (as in every
  case), and the ephemeral private key of Styx's first initiation, all from
  `wg genkey`/`wg genpsk` into the test's temporary directory. The peer
  takes the ephemeral through a test-only `--test-ephemeral FILE`: a
  `RandomSource` that returns it for the first 32-byte draw (no other draw
  is 32 bytes) and then wipes it. The kernel's ephemeral stays unknown; the
  checks below do not need it. Nothing prints a key.
- **Capture:** `styx_netns_capture` (`tests/netns/capture.cpp`) reads Styx's
  side of the veth through an `AF_PACKET` socket and writes each UDP
  payload to or from port 51820 as `out <hex>` / `in <hex>`. It is an
  observer on the wire, not part of the peer, which still logs no packet
  contents. The test runs a handshake, pings both ways and one full-MTU
  ping.
- **Check:** `tests/netns/check_transcript.py`, on `tools/refimpl/styxref.py`
  alone:
  1. the reference, as the kernel, consumes Styx's message 1 (mac1, the
     encrypted static key, the timestamp);
  2. it re-creates message 1 from the inputs and that timestamp:
     byte-identical;
  3. as Styx, it consumes the **kernel's** message 2 (mac1 and the AEAD),
     which yields the transport keys;
  4. every data packet of the session, both ways, decrypts under those
     keys to a keepalive or a well-formed IP packet, and re-encrypting it
     with the reference's padding rule (§1.5, decision 0005) gives the
     captured bytes exactly. At least one IP packet each way.

First run (kernel 7.2.14): 11 datagrams out, 10 in; message 1 re-created
byte for byte; the kernel's message 2 verified; 9 IP packets and 1
keepalive from Styx and 9 IP packets from the kernel, each re-encrypted
byte for byte, the full-MTU ones included.

Negative controls, on that capture: a different ephemeral ("no message 1
carries the injected ephemeral"); a different PSK (message 2: AEAD); one bit
flipped in a kernel data packet (that packet: AEAD); one bit flipped in
message 2 (mac1); and `--mtu 1500`, under which the reference pads the
1420-byte packets to 1424 ("data packet 7 differs from the reference's
encryption"). Each fails at the stated step.

What it adds over the golden vectors: those are made by the reference and
checked against the C++ and wireguard-go (decision 0007). Here the kernel
made message 2 and its data packets with its own code, and the reference
agrees with every byte. A second oracle for the KDF chain, the transport
keys, the data framing and the padding rule.

## The ephemeral-injection flag stays out of production (owner decision 2026-12-01)

`--test-ephemeral` fixes a handshake ephemeral, which is only acceptable in a
test. The owner asked that it cannot exist in a production build, with a
check.

**Where it can exist.** Only in `styx_netns_peer` (`tests/netns/peer.cpp`),
a test executable, and only when compiled with `STYX_NETNS_TEST_HOOKS`.
That definition is set for that one target, and only with
`-DSTYX_NETNS_TESTS=ON` (the `netns` presets, which inherit `debug`).
Configure fails if `STYX_NETNS_TESTS` is combined with a `Release`,
`RelWithDebInfo` or `MinSizeRel` build type. Without the definition, the
option, its parsing, the injecting `RandomSource` and its includes are not
compiled: the peer uses `SystemRandom` directly. While moving it, the
injected key's wipe changed from `memset` to `crypto::zeroize` (invariant
6).

**Checks** (ordinary tests, no root, run by every preset including
`release`):
- `NetnsPeer.TestHooksAbsentWithoutNetnsTests` (registered in every build
  without `STYX_NETNS_TESTS`): runs the built peer with `--test-ephemeral`
  and requires exit 2 with "unknown option --test-ephemeral". It also
  requires that none of `test-ephemeral`, `fix_next_ephemeral` or
  `TestRandom` appears in the binary's bytes.
- `NetnsPeer.TestHooksOnlyInTests` (every build): no file under `src/` or
  `cmake/`, and neither top-level CMake file, may name
  `STYX_NETNS_TEST_HOOKS`, `test-ephemeral`, `test_ephemeral` or
  `fix_next_ephemeral`. That covers the production binaries that do not
  exist yet. **There is no `styx` or `styx-engine` binary in the repository
  yet** (features 2 and 9), so "the release `styx` binary rejects the flag"
  cannot be tested directly. This guard keeps the hook out of the code
  those binaries will be built from, and the release build of the one
  binary that had it proves the flag is gone.

**Negative controls** (2026-12-01): a Release build of the peer with
`-DSTYX_NETNS_TEST_HOOKS=1` forced through `CMAKE_CXX_FLAGS` fails the
first check (the peer accepts the flag, then wants its other arguments); a
file in `src/` naming the hook fails the second; `-DSTYX_NETNS_TESTS=ON
-DCMAKE_BUILD_TYPE=Release` fails at configure.

**Lint coverage of the hook code** (owner request 2026-12-01). The
clang-tidy job lints the `fuzz` build, where the hooks are compiled out.
`tools/lint/run-clang-tidy.sh` therefore runs a second pass: every source
that names `STYX_NETNS_TEST_HOOKS` (found with `git grep`, so a later hooked
file is picked up too) is linted again with
`--extra-arg=-DSTYX_NETNS_TEST_HOOKS=1`. If no source names it, the script
fails rather than pass a check that covers nothing. Negative control: a
reinterpreting C-style cast placed inside the hook-only `TestRandom` fails
the job (`cppcoreguidelines-pro-type-cstyle-cast`, at a line only the second
pass compiles). A first attempt with `(u8 const*)` on a `u8*` did not fail:
adding `const` is an implicit conversion, which that check does not flag.
The control was too weak, not the pass.

**Carried forward** (owner decision 2026-12-01): the release
`styx-engine` must reject `--test-ephemeral`, contain no hook strings, and
be buildable only with `SystemRandom`. These are done-when items for
feature 2, where the binary is first built, re-checked in feature 9.
Recorded as CF-1 to CF-3 in `docs/features/carry-forward.md`, since
neither feature has a document yet (docs/ENGINEERING.md).

**What remains a seam.** `session::RandomSource` itself is an interface
(the handshake engine takes one), so a caller can always pass a source of
its choosing. That is the library's API, not a flag. Carry-forward CF-3
makes the engine binary construct `SystemRandom` and nothing else.

## Problems found while building it

All were in the harness or the test script; none was in the library.

- **Signals did not reach the peer.** A shell function run with `&` is a
  subshell, so `$!` named the subshell. Fixed by backgrounding
  `ip netns exec` itself, which execs the program.
- **First stock initiation lost.** `persistent-keepalive` set at
  configuration time makes the stock peer start a handshake before Styx is
  listening. The retry came 5 s later, outside ping's wait. It is now
  enabled after the handshake.
- **The passive keepalive timer** was first measured from the last
  authenticated packet, which the stock peer's 1 s keepalives kept moving.
- **IPv6 link-local and MLD packets** on the TUN device turned the
  confirmation keepalive into a data packet (allowed by §4.2, but it hid
  what the test checks). IPv6 is disabled inside both namespaces.

## Running it

- Locally: `tools/ci/run-local.sh netns` (a privileged `styx-ci` container
  as root; builds the `netns` preset and runs `ctest --preset netns`). **It
  changes the host kernel:** the container's first `ip link add ... type
  wireguard` and `tc qdisc ... netem` load `wireguard` and `sch_netem` into
  the host kernel, and they stay loaded after the container exits
  (`sudo modprobe -r wireguard sch_netem` unloads them). The script's header
  says so too.
- CI: the `netns` job in `.github/workflows/ci.yml` (`sudo modprobe`, then
  `sudo ctest --preset netns`).

**Check (pending the first CI run):** that the ubuntu-24.04 runner's kernel
has `wireguard` and `sch_netem`. The job installs
`linux-modules-extra-$(uname -r)` if `sch_netem` is missing. Record the
runner's kernel version here once it has run.

## Flakes are investigated, not retried (owner decision 2026-12-01)

A netns test that fails in CI and passes on a rerun is a bug to find, in
Styx, in the harness, or in the test's assumptions (as the contention loss
above was). The job has no retry: no `ctest --repeat until-pass`, no
re-run-on-failure step, no loosened loss threshold. Each failure gets its
logs read and a cause recorded here before anything else changes.

First CI failure (2026-12-03, `wggo.rekey.styx_initiates` on a 2-vCPU
runner): investigated in decision 0017.

## Not done here

- ~~Logs as a CI artifact.~~ Done 2026-12-03, see "Pins and versions"
  (`actions/upload-artifact`). ctest's output still carries the failure
  logs as well.
