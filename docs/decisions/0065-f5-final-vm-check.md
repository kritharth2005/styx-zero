# 0065: QEMU check of the final Feature 5 build

**Status:** measured 2026-12-30, on mains power, laptop idle. Build 8bce4fa
(push dispatch, 0064), static Release, GCC 13. Scripts: the local `vm-lab`
copy (`vm.sh`, `lab.sh`, `cmp.sh`), as in 0062.

## Functional scenarios (virtio taps with offloads, vhost off)

All six pass on the first run: `tunnel engine`, `tunnel kernel`,
`tunnel engine off`, `rekey engine`, `phone engine`, `phone kernel`.
Push mode engages on the owner in every tunnel run.

## Equal cores against kernel WireGuard (3 runs each way, median Gbit/s, tx / rx)

| vCPUs | Styx 8bce4fa | kernel | 0062 Styx | 0062 kernel |
|---|---|---|---|---|
| 1 | 2.99 / 2.98 | 2.32 / 2.33 | 2.98 / 2.93 | 2.39 / 2.35 |
| 2 | 3.45 / 4.40 (tx 3.07 to 4.42) | 3.79 / 3.82 | 2.93 / 4.10 | 3.91 / 3.80 |
| 4 | 3.92 / 3.53 (rx 3.10 to 3.88) | 4.02 / 3.98 | 3.98 / 4.24 | 4.05 / 4.04 |

The first attempt passed a wrong worker count to Styx (a script bug), so
its tunnel never came up; the kernel runs were valid. Both were rerun.

## 4 vCPUs, before and after push dispatch (5 runs each, alternating)

966b4ce (before 0064) against 8bce4fa, the same guests, one flow each way.

| vhost | 966b4ce tx / rx | 8bce4fa tx / rx | kernel tx / rx |
|---|---|---|---|
| off | 3.96 / 4.20 | 4.14 / 4.23 | (above: 4.02 / 3.98) |
| on | 4.60 / 4.75 | **5.85 / 5.71** | 4.19 / 4.16 (3 runs) |

- The lower 4-vCPU receive median above (3.53) does not hold with
  alternating runs: 4.23 against 4.20. It was run-to-run spread.
- With vhost off, both builds stop near 4.2 Gbit/s, the tap path's limit.
  With vhost on, push dispatch is 27% (tx) and 20% (rx) faster than
  before, and 1.4x kernel WireGuard.
- Push passes per run on worker 0: 24k to 40k (vhost off), 92k to 95k
  (on). Stuck take-backs (no helper took the job in time): about 40% of
  push passes with vhost off, 19% with vhost on. vCPUs are scheduled late,
  so helpers pick up work later than on bare metal. A candidate cost for
  the bottleneck study, not a correctness issue.
- vhost-net is available on the laptop (`/dev/vhost-net`, no install).
  `vm.sh` now takes `VHOST=on`.
