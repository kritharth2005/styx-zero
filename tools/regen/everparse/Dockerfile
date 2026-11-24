# EverParse 3d toolchain, built from source at fixed commits.
#
# Build and use it through tools/regen/everparse/build-image.sh and run.sh.
# Every input is pinned: change a pin only together with
# docs/decisions/0009-everparse-toolchain.md.
#
# The build follows upstream's own release packaging
# (src/package/package.sh: `make deps`, then `ADMIT=1 make package-subset`),
# restricted to 3d (EVERPARSE_ONLY_3D=1). Pulse stays enabled: with
# NO_PULSE=1 the package lacks EverParse3d.Prelude and 3d cannot verify
# anything (decision 0009). ADMIT=1 means the
# EverParse library proofs are not re-checked here; upstream's CI checks
# them at the pinned commit. Running 3d on a .3d file still verifies the
# generated code with F* and z3.

ARG BASE_IMAGE=ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

FROM ${BASE_IMAGE} AS build

# Ubuntu archive snapshot, so apt resolves the same package versions on every build.
ARG APT_SNAPSHOT=20261124T000000Z
# EverParse tag v2026.11.13.
ARG EVERPARSE_COMMIT=3eaa0aa22fc7bb6faca2f49412a8a6d7655db5fd
# EverParse carries an F* source snapshot (KaRaMeL included) in opt/FStar,
# so EVERPARSE_COMMIT pins F* and KaRaMeL too. opt/hashes.Makefile records
# the F* commit the snapshot was taken from; it is checked below.
ARG FSTAR_COMMIT=5144f5b30a42834ff5eb52e3c7664403344320dc
# ocaml/opam-repository master on 2026-11-23. Upstream's opt/Makefile runs
# `opam init` against the repository's moving HEAD; this fixes it. Package
# versions come from EverParse's opt/*.opam.locked files.
ARG OPAM_REPO_COMMIT=b5c50c368321f13c9f9bd53cdd802ac61f435ef8
# lib/everparse/z3-version.Makefile at EVERPARSE_COMMIT; same URL as F*'s
# .scripts/get_fstar_z3.sh. The hash matches GitHub's published asset digest.
ARG Z3_VERSION=5.3.0
ARG Z3_URL=https://github.com/Z3Prover/z3/releases/download/z3-5.3.0/z3_solver-5.3.0.0-py3-none-manylinux_2_27_x86_64.whl
ARG Z3_SHA256=b69e5ae0d82ecfc93cfdf19c4096daff479a1c59476590418d115b7f80d73a45

RUN apt-get update --snapshot "${APT_SNAPSHOT}" \
 && apt-get install --yes --no-install-recommends \
        bzip2 ca-certificates curl g++ gcc git libc6-dev libffi-dev libgmp-dev \
        m4 make opam patch pkg-config python3 rsync sudo time unzip \
 && rm -rf /var/lib/apt/lists/*

# z3, verified by hash, installed under the name deps.Makefile looks for
# (z3-$EVERPARSE_Z3_VERSION on PATH), so the build does not download it again.
RUN curl -fsSL --retry 5 -o /tmp/z3.whl "${Z3_URL}" \
 && echo "${Z3_SHA256}  /tmp/z3.whl" | sha256sum -c - \
 && unzip -q -d /tmp/z3 /tmp/z3.whl "z3_solver-${Z3_VERSION}.0.data/data/bin/z3" \
 && install -D -m0755 "/tmp/z3/z3_solver-${Z3_VERSION}.0.data/data/bin/z3" \
        "/opt/z3/bin/z3-${Z3_VERSION}" \
 && rm -rf /tmp/z3 /tmp/z3.whl
ENV PATH=/opt/z3/bin:$PATH

RUN useradd --create-home build
USER build
WORKDIR /home/build

RUN git init -q everparse \
 && git -C everparse fetch -q --depth 1 https://github.com/project-everest/everparse.git "${EVERPARSE_COMMIT}" \
 && git -C everparse checkout -q FETCH_HEAD \
 && test "$(git -C everparse rev-parse HEAD)" = "${EVERPARSE_COMMIT}" \
 && grep -qx "FStar_hash := ${FSTAR_COMMIT}" everparse/opt/hashes.Makefile \
 && grep -q "EVERPARSE_Z3_VERSION ?= ${Z3_VERSION}" everparse/lib/everparse/z3-version.Makefile

# The snapshot must be present; with no .git inside it, opt/Makefile never
# fetches F* again.
RUN test -f everparse/opt/FStar/Makefile -a -f everparse/opt/FStar/karamel/Makefile \
 && test ! -e everparse/opt/FStar/.git

# The opam root opt/Makefile would create, but against the pinned repository.
RUN cd everparse/opt \
 && opam init --yes --disable-sandboxing --no-setup --root=opam --compiler=5.3.0 \
        default "git+https://github.com/ocaml/opam-repository.git#${OPAM_REPO_COMMIT}"

# Parallel jobs; empty means nproc. F* jobs can each use several GB of RAM.
ARG JOBS=
# z3's licence at the pinned release tag (the wheel carries none).
ARG Z3_LICENSE_SHA256=e617cad2ab9347e3129c2b171e87909332174e17961c5c3412d0799469111337
# package.sh downloads licence texts from the `master` branches of F*,
# KaRaMeL, z3 and libffi. The .curlrc forces IPv4 for that step only
# (without an IPv6 route, each download first stalls for over a minute).
# The downloaded texts are then replaced with the ones for what was actually
# built: the in-tree F*/KaRaMeL snapshot, z3 at its tag (hash-checked) and
# Ubuntu's libffi8 copyright file.
RUN cd everparse \
 && mkdir -p /tmp/curlhome && printf 'ipv4\n' > /tmp/curlhome/.curlrc \
 && CURL_HOME=/tmp/curlhome EVERPARSE_ONLY_3D=1 OPAMYES=1 \
    make -f package.Makefile everparse -j"${JOBS:-$(nproc)}" \
 && test -x everparse/bin/everparse-3d.exe \
 && cp opt/FStar/LICENSE everparse/licenses/FStar \
 && cp opt/FStar/karamel/LICENSE-APACHE everparse/licenses/KaRaMeL-Apache \
 && cp opt/FStar/karamel/LICENSE-MIT everparse/licenses/KaRaMeL-MIT \
 && curl -4 -fsSL --retry 5 -o everparse/licenses/z3 \
        "https://raw.githubusercontent.com/Z3Prover/z3/z3-${Z3_VERSION}/LICENSE.txt" \
 && echo "${Z3_LICENSE_SHA256}  everparse/licenses/z3" | sha256sum -c - \
 && cp /usr/share/doc/libffi8/copyright everparse/licenses/libffi6 \
 && mkdir -p /home/build/smoke \
 && cp share/everparse/tests/3d/lowstar/Arithmetic.3d /home/build/smoke/

# The package is written with mode 0600 for some files (the F* checked files
# among them). run.sh runs as the caller's uid, and F* reports an unreadable
# checked file as "corrupt", so make everything world-readable.
RUN chmod -R a+rX everparse/everparse /home/build/smoke

FROM ${BASE_IMAGE}
ARG APT_SNAPSHOT=20261124T000000Z
# Runtime: the packaged binaries need libgmp and libffi; 3d calls a C
# compiler and its headers when it checks the generated C.
RUN apt-get update --snapshot "${APT_SNAPSHOT}" \
 && apt-get install --yes --no-install-recommends gcc libc6-dev libffi8 libgmp10 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /home/build/everparse/everparse /opt/everparse
COPY --from=build /home/build/smoke /opt/everparse-smoke
ENV PATH=/opt/everparse/bin:$PATH

# Smoke test: generate and verify validators for an upstream test file, as
# an unprivileged uid, the way run.sh uses the image.
USER 65534:65534
RUN cd /tmp \
 && HOME=/tmp bash /opt/everparse/everparse.sh --api lowstar --odir /tmp/smoke-out \
        /opt/everparse-smoke/Arithmetic.3d \
 && ls /tmp/smoke-out/*.c >/dev/null \
 && rm -rf /tmp/smoke-out
USER root
