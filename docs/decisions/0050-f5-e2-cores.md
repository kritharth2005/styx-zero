# 0050: Feature 5 E2, cores on the laptop and the CI runners

**Status:** check done, 2026-12-25. Laptop measured; runner from GitHub's
documentation and one public report, not from our own logs.

## Owner's laptop

From `lscpu`, sysfs `topology/` and `cpufreq/`, kernel 7.3.6-arch1-2:

| | P-cores | E-cores |
|---|---|---|
| CPU | i7-12700H (Alder Lake), 1 socket, 1 NUMA node | |
| Physical cores | 6 (core ids 0 to 5) | 8 (core ids 6 to 13) |
| Logical CPUs | 12: 0 to 11, SMT siblings (0,1), (2,3), ..., (10,11) | 8: 12 to 19, no SMT |
| Max frequency | 4.6 GHz (cores 0, 1, 4, 5); 4.7 GHz (cores 2, 3) | 3.5 GHz |
| Base frequency | 2.3 GHz | 1.7 GHz |
| L2 | 1.25 MiB per P-core | 2 MiB per cluster of 4 E-cores |
| L3 | 24 MiB shared | |

**Frequency behaviour.** `intel_pstate` active, governor `powersave` with
HWP (EPP `balance_performance`), turbo on (`no_turbo` = 0). Clocks follow
load and temperature, so benchmarks compare cycles, not nanoseconds, as
since Feature 2. On battery the package ran at about 1.9 GHz under load
and a 10 ms timing gate took 2 to 3 × as long (noted 2026-12-05); every
timing run in this feature is on mains, checked from
`/sys/class/power_supply/ACAD/online` first. (At the start of M0 it was 0.)

**Do 5 workers fit without sharing a physical core?** On P-cores alone,
yes: one per core on CPUs 0, 2, 4, 6 and 8, leaving core 5 (CPUs 10, 11)
and the E-cores for everything else. But a single-flow netns run uses the
same machine for both ends:

- engine to engine (E1, the GRO shape): two engines, 10 workers at W = 5,
  plus two kernel TCP stacks, softirq on both veth ends and iperf3. That
  does not fit in 6 P-cores; the second engine and the load generator go
  on E-cores, which run at most 3.5 GHz and have half the AVX2 throughput.
- engine to kernel WireGuard (Feature 2's baseline topology): kernel
  WireGuard spreads its crypto over every online CPU (padata), so it
  shares cores with the workers whatever the pinning.

So A4's W = min(5, physical cores) is 5 here, with the run pinned to P-cores
for the engine under test (one worker per physical core) and the rest
named in the report. §14 (2) already moves equal-core comparisons to the
QEMU lab.

## CI runners

`.github/workflows/ci.yml` runs every job on `ubuntu-24.04`. The repository
is public, so that label gets GitHub's standard runner: **4 vCPUs**, 16 GB
RAM (GitHub's runner reference; the 2024 change that doubled public
repositories to 4 vCPUs). The CPU is not stated by GitHub; one public
Geekbench run labelled as an Ubuntu 24.04 Actions runner shows an AMD EPYC
7763 with 2 cores and 4 threads, i.e. **2 physical cores with SMT**. Decision
0017 saw 2 vCPUs when the repository was private.

Frequency: a shared Azure VM; no control, no turbo state visible, and
neighbours share the host. EPYC 7763 is 2.45 GHz base, 3.5 GHz boost.

**Do 5 workers fit?** No: at most 2 physical cores, so A4 gives W = 2 and
those share with the kernel and the load generator. CI checks correctness
(W = 1, 2, 4 as §11.2 asks, oversubscribed at 4) and not the throughput
target, which is a mains-power laptop (or lab) measurement.

**To confirm** the runner's CPU from our own runs, the netns job would
print `lscpu` once. That needs a push; not done in M0.

Sources: GitHub Docs, "GitHub-hosted runners reference"; GitHub blog,
"GitHub-hosted runners: Double the power for open source" (2024-01-17);
browser.geekbench.com/v6/cpu/baseline/15363094.
