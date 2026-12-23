# Local stand-in for the GitHub Actions ubuntu-24.04 runner, with the same
# packages the CI jobs install (.github/workflows/ci.yml). g++-14 is included
# because the runner image ships it, and Clang uses the newest libstdc++ it
# finds. CMake is Ubuntu's 3.28.3, the project's minimum.
# Usage: tools/ci/run-local.sh
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git make file python3 python3-cryptography cmake ninja-build \
        gcc-13 g++-13 gcc-13-multilib g++-13-multilib gcc-multilib g++-multilib g++-14 \
        clang-19 llvm-19 libclang-rt-19-dev libfuzzer-19-dev clang-tidy-19 clang-format-19 \
        iproute2 iputils-ping wireguard-tools nftables ethtool \
    && rm -rf /var/lib/apt/lists/*
COPY install-go.sh /tmp/install-go.sh
RUN /tmp/install-go.sh /usr/local && rm /tmp/install-go.sh
ENV PATH=/usr/local/go/bin:$PATH
RUN git config --global --add safe.directory '*'
