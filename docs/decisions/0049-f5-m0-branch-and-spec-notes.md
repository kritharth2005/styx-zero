# 0049: Feature 5 M0, branch point and notes on the specification

**Status:** recorded, 2026-12-25. M0 of
`docs/features/05-crypto-pipeline-and-peer-index.md`.

## Branch point (deviation)

The specification says to branch from `main` after the 0048 fixes merge.
The owner chose to start before that: `feature-05-crypto-pipeline` starts at
`d4bb7f1`, the tip of `claude/project-thread-rl8x2c` (PR #2, the 0048
fixes, not yet merged). If PR #2 changes before it merges, that branch is
merged into this one.

## Citations in the specification

- §5.4 and §14 name decision 0046 for the one-pass AEAD and for the
  regression limits (send ≤ 100, receive ≤ 165). Both are in 0047; 0046 is
  the receive peer cache.
- E3 gives "94 send / 164 receive after 0046". Those are 0044's figures;
  after 0046, receive measured 160 to 162 (send unchanged at 95 to 98).
  E3 measures again (0054).
- §6.1 describes the index table to replace as "simple" and the new one
  with open addressing and tombstones. The table today is already
  lock-free with no probing and no tombstones (0051). Raised there for the
  owner.

## wireguard-go available locally

- Binary used by the F4 benchmarks (`build/f4bench/wireguard-go` in the
  F4 worktree): `wireguard-go v0.0.20250522` by its `--version`, built with
  go1.27.4 from module `golang.zx2c4.com/wireguard`
  `v0.0.0-20261024220952-b3bc704ef0ee`, i.e. upstream commit `b3bc704ef0ee`
  of 2026-10-24 (`go version -m`). Its source has the TUN offloads
  (`tun/offload_linux.go`, `IFF_VNET_HDR`) and UDP GSO/GRO
  (`conn/gso_linux.go`, `UDP_SEGMENT`, `UDP_GRO`).
- The same pseudo-version is the one in the local Go module cache.
- **Its offloads are active** (styx-bench container, kernel 7.3.6, a
  netns, `strace` of its start): `TUNSETOFFLOAD 0x67` succeeds (checksum,
  TSO4, TSO6, USO4, USO6), so `ethtool -k` on its TUN shows
  `tx-tcp-segmentation`, `tx-tcp6-segmentation` and `tx-udp-segmentation`
  on; every UDP socket gets `setsockopt(UDP_GRO, 1)` and answers
  `getsockopt(UDP_SEGMENT)`, which is its test for UDP GSO. Script:
  `build/f5/wggo-offload.sh` (not committed).
