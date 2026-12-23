# 0009: EverParse 3d toolchain, built from fixed commits in Docker

**Status:** decided (the owner asked for a from-source build at fixed commits, 2026-11-24).
**Date:** 2026-11-24

## Context

M2 generates the four message validators with EverParse's `3d` from
`src/styx/proto/wire.3d`. EverParse is a generator only, not a runtime
dependency (docs/ENGINEERING.md). Its output is checked in, and it is regenerated only
with scripts in `tools/regen/`. Regeneration must be reproducible, so the
toolchain is pinned.

## What was checked (2026-11-24)

- **EverParse** latest release `v2026.11.13` = commit
  `3eaa0aa22fc7bb6faca2f49412a8a6d7655db5fd`. Upstream also publishes a
  prebuilt Linux x86-64 tarball for it. The owner chose a source build, so the
  inputs can be audited and rebuilt.
- **F\* and KaRaMeL** are not fetched separately. EverParse carries an F\*
  source snapshot, KaRaMeL included, in `opt/FStar/` (2,313 files), and
  `opt/hashes.Makefile` records the F\* commit it was taken from:
  `5144f5b30a42834ff5eb52e3c7664403344320dc`. Pinning the EverParse commit
  therefore pins both. A first attempt also cloned F\* at that commit, which
  failed, because the snapshot's files are already in the tree.
- **z3** 5.3.0 (`lib/everparse/z3-version.Makefile`). F\*'s
  `.scripts/get_fstar_z3.sh` downloads it by version with no checksum. The
  image downloads the same wheel itself and checks sha256
  `b69e5ae0d82ecfc93cfdf19c4096daff479a1c59476590418d115b7f80d73a45`. That
  matches the digest GitHub publishes for the asset. It is installed as
  `z3-5.3.0` on `PATH`, where `deps.Makefile` finds it and skips the download.
- **OCaml packages:** EverParse's release build installs from its
  `opt/*.opam.locked` files (`opt/release.Makefile`), which fix every package
  version, including OCaml 5.3.0. Upstream runs `opam init` against
  opam-repository's moving HEAD. The image instead pins it to
  `b5c50c368321f13c9f9bd53cdd802ac61f435ef8` (master, 2026-11-23).
- **Base image and apt:** `ubuntu:24.04@sha256:562111b8…` plus the Ubuntu
  archive snapshot `20261124T000000Z` (`apt-get update --snapshot`). apt
  therefore resolves the same package versions on every build.

## Outcome

`tools/regen/everparse/`:

- `Dockerfile`: two stages. The build stage runs upstream's packaging path,
  `make -f package.Makefile everparse` (which is `src/package/package.sh`: `make
  deps`, then `ADMIT=1 make package-subset`), with `EVERPARSE_ONLY_3D=1`. The runtime stage holds only the packaged `everparse/`, plus
  `gcc` and the libraries it needs. Its last step generates validators for
  upstream's `Arithmetic.3d` test with `--api lowstar` as a smoke test.
- `build-image.sh` builds the image as `styx-everparse:v2026.11.13`. A cold
  build compiles OCaml, F\* and KaRaMeL.
- `run.sh` runs `everparse.sh` in the image with the repository mounted.
  M2's regeneration script for `wire.3d` will call it.

Choices:

- **3d only, Low\* API.** `EVERPARSE_ONLY_3D=1` leaves out CBOR, CDDL, ASN.1
  and COSE. Styx needs only C validators from `.3d`, through the API
  upstream's packaging workflow tests with `everparse.sh --api lowstar`.
- **Pulse stays enabled.** The first build also set `NO_PULSE=1`. That build
  succeeded, but the image's smoke test then failed with `Namespace
  'EverParse3d.Prelude' cannot be found`, because the top-level Makefile adds
  `lib/everparse/3d` (the prelude every generated module needs) only when Pulse
  is enabled. Pulse is part of the same F\* snapshot (`opt/FStar/pulse/`), so
  enabling it adds no unpinned input, only build time.
- **Library proofs admitted during the build (`ADMIT=1`)**, as upstream's own
  release package does (`src/package/package.sh:91`). EverParse's library
  lemmas are checked by upstream CI at the pinned commit, not again here.
  Running `3d` on a `.3d` file still checks the generated code with F\* and
  z3. That is the part specific to Styx.

Known limits on reproducibility:

- `package.sh` downloads licence texts for F\*, KaRaMeL, z3 and libffi from
  each project's `master` branch, with plain `curl -L`. That step runs with
  IPv4 forced through a `.curlrc`. Without an IPv6 route in Docker, each
  download first stalled for about 75 to 135 s. The texts are then replaced
  with the licences of what was actually built: F\* and KaRaMeL from the
  in-tree snapshot, z3 from its `z3-5.3.0` tag (sha256-checked), and libffi
  from Ubuntu's `libffi8` copyright file. Nothing downloaded from `master`
  stays in the image.
- Network fetches (GitHub, opam sources and the Ubuntu snapshot) must still
  serve the same bytes. opam checks package archives against the checksums
  in the pinned opam-repository.

## Changing a pin

Bump `EVERPARSE_COMMIT` (and `FSTAR_COMMIT` and `Z3_*` to match what that
commit's `opt/hashes.Makefile` and `z3-version.Makefile` say), along with
`OPAM_REPO_COMMIT`, `APT_SNAPSHOT` and `BASE_IMAGE` if needed. Rebuild, then
regenerate the validators and pass the golden vectors and validator tests in
the same change. Record the bump here.

## Verification (2026-11-24)

Built on the dev machine (i7-12700H, 15 GB RAM) with
`tools/regen/everparse/build-image.sh --build-arg JOBS=6`. Measured step times:
apt about 30 s, z3 download about 2.5 min, `opam init` (compiles OCaml
5.3.0) about 7 min, and the package step 6 to 13 min across runs. A cold
build takes about 20 to 25 minutes. The image is 1.5 GB.

- `everparse-3d.exe --version` prints `EverParse/3d v2026.11.13`.
- The image's smoke test runs as an unprivileged uid. It generates and
  verifies upstream's `Arithmetic.3d` ("Verified module: Arithmetic … All
  verification conditions discharged successfully … EverParse succeeded!").
- `tools/regen/everparse/run.sh --api lowstar --odir build/everparse-smoke/out
  build/everparse-smoke/Arithmetic.3d`, run from the repository as the
  developer's uid, writes `Arithmetic.c`, `ArithmeticWrapper.{c,h}` and
  `EverParse.h`, owned by that uid.
- `/opt/everparse/licenses/` holds the pinned texts described above.

Two failures were found and fixed on the way. Both stay covered by the
smoke test:

1. With `NO_PULSE=1`, `EverParse3d.Prelude` is missing (see Choices).
2. The package contains files with mode 0600 (the F\* checked files among
   them), owned by the build stage's user. Run as any other uid, F\*
   reported `Prims.fst.checked` as "corrupt". Root ignored the mode, so a
   smoke test run as root passed. The build stage now runs `chmod -R a+rX`,
   and the smoke test runs as uid 65534.
