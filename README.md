# Styx

Styx is a VPN for Linux, written in C++23. It is built for reliability first
and speed second. The tunnel must not fail silently, drop traffic on a rekey,
or lock the user out. The data plane is designed like HPC code: every
allocation, atomic, cache miss and syscall on the hot path needs a reason.

On the wire, Styx protocol v1 is byte-for-byte the WireGuard protocol: the
same four messages, the same Noise IKpsk2 handshake, key derivation and
cookies. This means:

- the handshake's security rests on WireGuard's machine-checked proof;
- the Linux kernel module and wireguard-go serve as independent oracles in
  the tests;
- stock WireGuard peers can connect to Styx.

Styx-specific behaviour sits above the wire.

When finished, Styx will have two programs:

- **`styx-engine`**, a privileged daemon. It owns the TUN device, the UDP
  socket, the handshake, encryption, routing and the firewall kill switch.
- **`styx`**, an unprivileged command-line client. It talks to the engine
  over a Unix domain socket and never handles packets or session keys.

## Status

Styx is built one feature at a time. Each feature has a written
specification before any code, and each decision taken along the way is
recorded in [`docs/decisions/`](docs/decisions/).

| Feature | Contents | State |
|---|---|---|
| 1 | Wire protocol and cryptographic sessions: the `styx::crypto`, `styx::proto` and `styx::session` library, golden vectors, fuzzers, interop with kernel WireGuard and wireguard-go ([spec](docs/features/01-wire-protocol-and-sessions.md)) | done |
| 2 | Engine runtime skeleton: the `styx-engine` daemon's threads, rings, timer wheel, buffer pool, receive steering, crash-only startup, liveness checking and release audit. It runs real tunnels against stock WireGuard, with interim plain I/O and a config file ([spec](docs/features/02-engine-runtime-skeleton.md)) | done |
| 3 | Peer lifecycle and timers | in progress |
| 4 | Data-plane I/O: TUN offloads, UDP GSO/GRO, segmentation and coalescing | designed |
| 5–10 | Parallel crypto pipeline, MTU discovery, kill switch and routing, persistence, control socket, observability | planned |

The `styx` client does not exist yet. The full roadmap is in
[`docs/ENGINEERING.md`](docs/ENGINEERING.md#roadmap).

## Building

Requirements:

- Linux on x86-64 or AArch64
- GCC 13+ or Clang 19+
- CMake 3.28+ and Ninja
- Python 3.10+ with the `cryptography` package (golden-vector tooling)

On Ubuntu 24.04:

```sh
sudo apt install ninja-build python3-cryptography g++-13
```

Every build uses a preset and writes to `build/<preset>`:

```sh
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

| Preset | Purpose |
|---|---|
| `debug` | Debug build |
| `release` | Optimised build |
| `asan` | AddressSanitizer + UndefinedBehaviorSanitizer |
| `tsan` | ThreadSanitizer |
| `fuzz` | libFuzzer targets (Clang) |
| `i386` | 32-bit build, to catch integer-width bugs |
| `netns` | Interop tests against kernel WireGuard and wireguard-go (needs root) |

`STYX_ASSERT` stays enabled in every build type. An internal invariant
failure aborts the process.

### Interop tests

The `netns` tests need root, network namespaces, TUN, and the `wireguard`
and `sch_netem` kernel modules. The simplest way to run them is in the
privileged CI container:

```sh
tools/ci/run-local.sh netns
```

This loads the `wireguard` and `sch_netem` modules into the **host** kernel,
and they stay loaded afterwards (decision 0016). By default the rekey
scenarios allow no packet loss anywhere in the stream. CI sets
`STYX_REKEY_STRICT=0`, which judges loss only around the rekey, against the
stream's own background (decision 0017).

### Running CI locally

`tools/ci/run-local.sh [job...]` runs the jobs in `.github/workflows/ci.yml`
in an Ubuntu 24.04 container, using a copy of the working tree. Logs go to
`build/ci-logs`. The job names are listed in `tools/ci/jobs.sh`.

## Running the engine

`styx-engine` is usable today for point-to-point tunnels with stock
WireGuard peers. It reads a config file in the format `wg showconf` prints,
plus a `[Styx]` section:

```ini
[Interface]
PrivateKey = <base64>
ListenPort = 51820

[Peer]
PublicKey = <base64>
AllowedIPs = 10.8.0.2/32
Endpoint = 192.0.2.1:51820   ; optional
PersistentKeepalive = 25     ; optional

[Styx]
InterfaceName = styx0
MTU = 1420
Workers = 1
MaxPeers = 64
```

```sh
sudo install -D -m 600 -o root engine.conf /etc/styx/engine.conf
sudo build/release/src/styx-engine/styx-engine --config /etc/styx/engine.conf
```

The engine refuses a config file that is not owned by root or that group or
others can read, and it rejects unknown keys. It creates the TUN interface
and brings it up, but does not yet assign addresses or routes (that is
feature 7), so set those with `ip addr` and `ip route`. A systemd unit
(`Type=notify`, with a watchdog) is in
[`packaging/styx-engine.service`](packaging/styx-engine.service). The
config format is specified in feature 2 §9.1.

## Repository layout

| Path | Contents |
|---|---|
| `src/styx/` | The library: `core`, `crypto`, `proto`, `session` (feature 1); `engine`, `rt` (runtime primitives) and `os` (system-call wrappers) (feature 2) |
| `src/styx-engine/` | The `styx-engine` daemon's entry point |
| `packaging/` | systemd unit |
| `tests/` | GoogleTest suites, golden vectors, the netns interop harness |
| `fuzz/` | libFuzzer targets for every parser and protocol entry point |
| `bench/` | Micro-benchmarks |
| `third_party/` | Vendored dependencies, each pinned by a `VERSION` file |
| `tools/refimpl/` | Python reference implementation and vector generator |
| `tools/xcheck/` | Cross-check of the golden vectors against wireguard-go |
| `tools/regen/` | Scripts that regenerate vendored and generated code |
| `tools/ci/`, `tools/lint/` | Local CI runner, clang-tidy and clang-format checks |
| `docs/` | Documentation (see below) |

## Correctness gates

- **Golden vectors.** `tests/vectors/` is generated by an independent
  Python implementation written from the spec. Every protocol or crypto
  change must reproduce the vectors byte for byte. A vector is never edited
  to make a test pass.
- **Cross-checks.** The vectors are checked against wireguard-go, and the
  library is run live against kernel WireGuard and wireguard-go.
- **Sanitizers and fuzzing.** ASan, UBSan and TSan run in CI on GCC and
  Clang. Every network-facing parser has a fuzz target.
- **Generated parsing.** All untrusted input goes through validators
  generated by EverParse. There is no hand-written parsing of network bytes.
- **Verified crypto.** The primitives come from HACL\* (formally verified,
  with runtime CPU dispatch).

## Dependencies

Each dependency is vendored and pinned, and each removes a named cost:

- **HACL\*:** verified cryptographic primitives.
- **liburcu:** RCU for publishing keypairs without locks on the data path.
- **EverParse:** used only to generate the validators; not a runtime
  dependency.
- **GoogleTest:** tests only.

## Documentation

| Document | What it covers |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | How the pieces fit: threads, data path, key lifecycle, with sources for every claim |
| [`docs/ENGINEERING.md`](docs/ENGINEERING.md) | Engineering rules: priorities, invariants, code conventions, dependencies, testing |
| [`docs/features/`](docs/features/) | One specification per feature, plus [`carry-forward.md`](docs/features/carry-forward.md) for work deferred between features |
| [`docs/decisions/`](docs/decisions/) | Numbered decision records: the question, what was measured or checked, and the outcome |

## License

Styx is released under the [MIT License](LICENSE). The vendored
dependencies in `third_party/` keep their own licenses, which are included
with each of them.
