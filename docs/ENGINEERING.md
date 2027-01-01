# Engineering rules

The rules every change to Styx follows: what the project optimises for, the
invariants no change may break, the code conventions, the dependency policy
and the testing rules. Code comments, CI configuration and decision records
cite this file by section name ("Errors", "Integers") or by invariant number
("invariant 11").

## What Styx is

Styx is a VPN for Linux, written in C++. It has two programs:

- **`styx-engine`**: a privileged daemon that owns everything that touches
  packets, keys and the network: the TUN device, the UDP socket, the
  handshake, encryption, routing and the firewall kill switch.
- **`styx`**: an unprivileged command-line client that talks to the engine
  over a Unix domain socket. It never handles packets or session keys.

## Roadmap

The repository is built one feature at a time, in this order. Each feature
gets a specification in `docs/features/` before any code is written for it,
and later features are not built ahead of the current one.

| # | Feature | Status |
|---|---|---|
| 1 | Wire protocol and cryptographic sessions | done ([spec](features/01-wire-protocol-and-sessions.md)) |
| 2 | Engine runtime skeleton: threads, timer wheel, buffer pool, receive steering, crash-only startup, release audit | done ([spec](features/02-engine-runtime-skeleton.md)) |
| 3 | Peer lifecycle and timers: connect, rekey, retry, keepalive, dead-peer detection, cancellation, roaming | done ([spec](features/03-peer-lifecycle-and-timers.md)) |
| 4 | Data-plane I/O: TUN offloads, UDP GSO/GRO, segmenter and coalescer, socket buffers, drop accounting | done ([spec](features/04-data-plane-io.md)) |
| 5 | Parallel crypto pipeline and peer index: work stealing, per-peer ordered completion, index table, allowed-IPs trie, run-time peers | current ([spec](features/05-crypto-pipeline-and-peer-index.md)) |
| 6 | MTU and path MTU discovery | not designed yet |
| 7 | Kill switch, routing and DNS | not designed yet |
| 8 | Desired state, persistence and recovery | not designed yet |
| 9 | Engine side of the control socket | not designed yet |
| 10 | Observability and benchmark harness | not designed yet |

Requirements already decided for features that are not designed yet are
kept in [`features/carry-forward.md`](features/carry-forward.md) until their
feature's specification takes them over.

## Priorities

1. **Reliability.** The tunnel must not fail silently, drop traffic on a
   rekey, or lock the user out. When reliability and speed conflict,
   reliability wins unless the feature specification says otherwise.
2. **Speed.** This is an HPC-grade data plane. Per-packet costs matter:
   allocations, atomics, cache misses, system calls and branches on the hot
   path each need a reason. Performance choices are argued with numbers or a
   mechanism, not adjectives.

## How work is done

- **The feature specification is the spec.** Where it is ambiguous, wrong or
  in conflict with this file, the conflict is raised and resolved, not
  guessed around. Items marked **Assumption** are defaults not yet
  confirmed: code builds on them but keeps them easy to change.
- **Checks come first.** Items marked *Check* in a specification are
  verified against the real library or reference before code depends on
  them, and the outcome is recorded in [`decisions/`](decisions/): one short
  file per decision, with the context, what was checked and the outcome.
- **Stay inside the current feature.** When a later feature's part is
  needed, the smallest seam is added (an interface or a test-only stub) and
  noted in a decision record.
- **Test first for protocol code.** The golden-vector or property test is
  written before the implementation it checks.
- **Small commits**, each one building and passing the tests, with an
  imperative subject under 72 characters and a body that says why.

## Invariants

These hold for all code in the repository. Changing one needs an explicit,
recorded decision.

1. Each session has two independent keys, one per direction. A (key, nonce)
   pair is never used twice.
2. Every data packet is found by its receiver index alone. There is no trial
   decryption.
3. Replay windows are per keypair and are only changed after a packet has
   been authenticated.
4. A new keypair never replaces a working one until it is confirmed.
5. Handshake messages never share a queue, a backpressure path or a drop
   policy with data packets.
6. Key memory is zeroed with a non-elidable zeroize (`explicit_bzero` or
   equivalent, never `memset`), and only after no thread can still be using
   it.
7. All parsing of bytes from the network goes through the generated
   validators. There is no hand-written parsing of untrusted input.
8. Any internal invariant failure aborts the process (`STYX_ASSERT`, enabled
   in every build type). Undefined behaviour that keeps running is worse
   than a crash.
9. The hot path never allocates. Pools are sized up front; when a pool is
   empty, the engine applies backpressure or drops, never `new`.
10. Nothing on the data path blocks on the control path, and nothing on the
    control path blocks on a slow client.
11. The release `styx-engine` binary contains no test hooks and uses only
    the system random number generator. Test hooks build only into
    `styx-engine-testhooks`; the `release-audit` tests enforce this.

## Code conventions

- **Language:** C++23. Compilers: GCC 13+ and Clang 19+; CI builds with
  both.
- **Build:** CMake 3.28+ with Ninja, through the presets in
  `CMakePresets.json`.
- **Errors:** `std::expected<T, Error>` for anything that can fail on bad
  input. Engine code has no exceptions (engine targets build with
  `-fno-exceptions`; test code may use them). Dropping a bad packet is a
  normal result, not an error path that logs.
- **Warnings:** `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`. A
  silenced warning carries a comment saying why.
- **Integers:** fixed-width types (`std::uint32_t` and so on, aliased as
  `u32` in `styx/core/types.hpp`). Wire integers are little-endian unless the
  specification says otherwise, and are converted explicitly; a buffer is
  never cast to a struct.
- **Ownership:** RAII everywhere. Secret material lives only in
  `SecretKey`-style types that zeroize on destruction and cannot be copied.
- **Concurrency:** every mutable field states its owning thread in a
  comment. Shared mutable fields written by more than one thread sit on
  their own cache line (`alignas(64)`).
- **Namespaces and layout:** `namespace styx::<module>`, headers in
  `src/styx/<module>/`, tests in `tests/<module>/`.
- **Formatting:** `clang-format` with the repository's `.clang-format`;
  `clang-tidy` is clean on every changed file.

## Dependencies

Every dependency must remove a named cost (formal verification, years of
hardening, or a large amount of code). None is added without saying which
cost it removes.

- Third-party C code is **vendored and pinned** under `third_party/<name>/`
  with a `VERSION` file naming the upstream commit or release.
- **Generated code** (HACL\*, EverParse output) is checked in under
  `src/styx/*/generated/` and never edited by hand. It is regenerated only
  with the scripts in `tools/regen/`, and only together with a passing
  golden-vector run.
- Allowed for feature 1: HACL\* / EverCrypt, EverParse (generator only, not
  a runtime dependency), liburcu, GoogleTest (tests only), Python 3 with the
  `cryptography` package (test-vector tooling only).
- Allowed for feature 2: nothing new. `sd_notify`, the reuseport BPF program
  and the config parser are written in the repository (no libsystemd, no
  libbpf). CI may install `wireguard-tools`, `iperf3` and `binutils` for
  tests.
- Allowed for features 3 and 4: nothing new. Their reference models use the
  Python 3 standard library only.
- Allowed for feature 5: nothing new in engine code. Tests and benchmarks
  may use GenMC (model checking of the new lock-free structures), and the
  benchmark may build wireguard-go and BoringTun at pinned versions; none
  of these link into `styx-engine`.

## Testing

- `ctest --preset <preset>` runs everything that does not need root.
- Tests that need network namespaces are labelled `netns` and run as root
  (CI runs them in a privileged job; locally, `tools/ci/run-local.sh netns`).
- The golden vectors in `tests/vectors/` gate every change to protocol or
  crypto code. A vector is never edited to make a test pass: if a vector is
  wrong, the generator is fixed and the commit says why.
- No test is skipped, disabled or weakened to get a green build.
- Fuzz targets live in `fuzz/` and build in the `fuzz` preset. Every new
  parser or protocol entry point gets one.

## What not to do

- Invent protocol fields, constants or message types. They come from the
  specification.
- Log packet contents, inner addresses or keys, at any log level.
- Reach for a general-purpose framework (Boost.Asio, a DI container, a JSON
  library) in engine code without a specification asking for it.
