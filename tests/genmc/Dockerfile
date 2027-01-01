# GenMC for the Feature 5 models (decision 0056): pinned commit, LLVM 19.
# docker build -t styx-genmc tests/genmc && tests/genmc/run.sh
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    git ca-certificates cmake make g++-14 clang-19 llvm-19-dev libclang-19-dev libhwloc-dev \
    libffi-dev zlib1g-dev libzstd-dev libedit-dev bc \
 && rm -rf /var/lib/apt/lists/*
ARG GENMC_COMMIT=fab5bba7d9efaf76990227c2f59d62c11c7ea2a3
RUN git init /genmc && cd /genmc \
 && git fetch --depth 1 https://github.com/MPI-SWS/genmc.git "$GENMC_COMMIT" && git checkout FETCH_HEAD \
 && cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14 \
      -DLLVM_DIR=/usr/lib/llvm-19/lib/cmake/llvm \
 && cmake --build build -j"$(nproc)" && cmake --install build && rm -rf /genmc
