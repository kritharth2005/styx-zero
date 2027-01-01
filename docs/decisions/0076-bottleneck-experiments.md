# 0076: Where the time goes at full speed, and three experiments that did not pay

Status: measured 2026-12-31 and 2027-01-01, for the owner. Nothing landed.

All numbers are from one laptop (i7-12700H, 6 P-cores with two hardware
threads each, 8 E-cores), idle and on mains, in network namespaces, one host.
They say where Styx spends its time here, not how it compares on two machines.

## 1. The profile (F6 tip 5d709c0, RelWithDebInfo)

A is one engine with W workers; B is one engine per peer. perf samples the
whole machine (cpu-clock), and /proc gives each thread's CPU.

| Case | Speed (Gbit/s) | A's threads busy |
|---|---|---|
| 1 flow, W = 5 | 8.4-8.5 tx, 8.9 rx | owner 93% on receive, helpers 52 / 29 / 4% |
| 4 flows over 4 peers, W = 5 | 15.0 tx, 14.8 rx | 4 owners 91-96%, 5th worker 29% |
| 1 flow, null AEAD | about 21 | owner about 90% |
| 4 peers, null AEAD | about 42 | owners 82-89% |

- The receiving owner's time: AEAD 48%, kernel copies 19% (UDP receive
  about 10%, TUN write about 9%), kernel page zeroing 4% (the kernel's
  init_on_alloc), engine logic about 15%, other kernel work the rest.
- Across A's engine with 4 peers: AEAD 68%, engine code 13%, kernel copies
  10%, other kernel 6%, network stack 3%.
- AEAD already runs the one-pass AVX2 HACL* path (0047). Removing the copies
  needs zerocopy, which veth loopback undoes. What was left to try was
  taking work off the owner.

## 2. The experiments

Each is its own local branch from 5d709c0. Each branch's commit message
holds the expected gain and the pass rule, committed before any measurement.

| Branch | Change | Lines |
|---|---|---|
| f6-exp-e1-leave4 (4ef1fa9) | under load the owner leaves 4 jobs per pulling helper, not 2 | +2 / -2 |
| f6-exp-e2-leave-all (5bb010c) | under load the owner leaves every queued job to helpers (takes them back when no steal happened) and wakes a helper per waiting job | +6 / -6 |
| f6-exp-e3-pin (faba471) | worker k pinned to the k-th physical core, fastest first | +52 |

Pass rule (the same for all three): 1-flow speed (mean of tx and rx) or
4-peer aggregate at least +5% at W = 5; no speed measure down more than 2%;
CPU per byte at 3 Gbit/s at most +5%; idle cycles at most +10%; loaded ping
p99 at most +10%.

Correctness: each passed the netns subset (combo, ofo, churn, nonce, gro,
wggo rekey-load; 6 of 6). E2 also passed the subset under TSan (6 of 6) and
the stall tests (stall, stall-idle, stall-bulk, wedge, backpressure,
socket-drops; 6 of 6). GenMC for E2's push_wake model did not finish (§4).

## 3. Results: 5 alternating rounds, medians [min-max], change against base

| Measure | Base | E1 | E2 | E3 |
|---|---|---|---|---|
| W5 1 flow tx | 9.43 [9.24-9.67] | 9.45 +0.2% | 9.28 -1.5% | 8.35 -11.5% |
| W5 1 flow rx | 9.23 [8.93-9.36] | 9.30 +0.7% | 9.19 -0.5% | 8.79 -4.8% |
| W5 4 peers tx | 15.05 [15.01-15.18] | 15.07 +0.1% | 15.27 +1.5% | 14.03 -6.8% |
| W5 4 peers rx | 14.67 [14.65-14.76] | 14.66 -0.1% | 15.44 +5.2% | 14.49 -1.2% |
| W4 1 flow tx / rx | 9.37 / 9.25 | -0.1 / +0.4% | +1.5 / +1.4% | -8.2 / -3.8% |
| W4 4 peers tx / rx | 15.24 / 14.56 | -0.5 / -0.4% | +0.1 / +1.0% | -7.3 / -1.2% |
| W2 1 flow tx / rx | 9.24 / 9.10 | -2.2 / -2.0% | -1.8 / -2.3% | -11.8 / -12.9% |
| W2 4 peers tx / rx | 10.60 / 10.19 | +0.0 / -0.4% | -0.9 / -1.3% | +0.3 / -1.7% |
| W5 CPU/byte at 3G tx / rx | 18.52 / 18.36 | -1.7 / -1.4% | -2.0 / +0.4% | +4.1 / +1.9% |
| W5 CPU/byte at max tx / rx | 10.01 / 10.00 | +0.2 / +1.1% | +2.9 / +2.9% | +0.6 / +0.3% |
| W5 idle Mcycles/s | 165 [104-363] | -17.5% | -13.0% | -14.2% (one run 4756) |
| W5 loaded ping p99 (us) | 4550 [4460-4800] | -1.1% | -6.2% | -20.2% |
| W1 CF-4 send / recv | 56.1 / 100.8 | +4.1 / -0.6% | +3.9 / +1.4% | +10.9 / -12.4% |
| W4 CF-4 send / recv | 123.9 / 174.4 | -1.5 / -2.6% | +1.0 / +1.8% | -8.6 / -2.8% |
| syscalls per packet | 0.08-0.11 | same | same | same |

Verdict against the committed rule:
- E1 fails: no gain (1 flow +0.4%, 4 peers +0.0%) and W2 1 flow down 2.2%.
- E2 fails: 4 peers +3.4% (rx +5.2%, tx +1.5%), 1 flow -1.0%, W2 1 flow down 2.3%.
- E3 fails: slower almost everywhere (1 flow -8.1%, 4 peers -4.0%).

The idle figures move by 13-18% in every variant because the base's own
runs spread from 104 to 363 Mcycles/s: noise, not a gain. CF-4 here runs
after heavier tests in each round and reads lower than in 0075; compare
only within this table.

## 4. E2 in guests, and GenMC

2- and 4-vCPU guests, vhost on, Styx both ends, 4 runs each way,
alternating, Gbit/s:

| vCPUs | Base tx / rx | E2 tx / rx |
|---|---|---|
| 2 | 6.00 / 5.95 | 6.33 / 6.34 (+5.5 / +6.6%) |
| 4 | 5.99 / 5.98 | 5.74 / 5.75 (-4.2 / -3.8%) |

GenMC (push_wake with E2's wake threshold, RC11): no error in 100 minutes,
but the run did not finish (timeout), so it proves nothing either way. The
looser threshold lets the owner ring more often, which grows the state space.

## 5. Why E2 did not lift one flow (profiled 2027-01-01)

Base and E2 profiled twice each, alternating, one flow, W = 5 at both ends.
The laptop was on battery for this run (AC 0; speeds about 7.5 Gbit/s, not
9), so compare only base against E2 here.

| | Base | E2 |
|---|---|---|
| Receiving owner busy | 85-87% | 84-86% |
| Its time in AEAD | 53% | 51-52% |
| Its time in kernel copies | 17-18% | 19% |
| Receive jobs inline / offloaded | 167k / 147k | 163k / 147k |
| Sending owner busy | 68-70% | 62-64% |
| Its time in AEAD | 45-47% | 35-37% |
| Send jobs offloaded; take-backs | 126k; 30k | 146k; 18k |
| Owner time in retire / take / steal | 0-1% | 0-1% |
| iperf3 | about 23% | about 23% |

E2 did move send crypto off the sending owner, but the flow is limited by
the receiving owner, and there nothing changed: about half of the receive
jobs run inline on the owner in both builds, and its AEAD share stays near
half its time. The owner does not wait on helpers (retire, take and steal
are under 1%). So E1 and E2 changed the queued share, which is not where
the receiving owner's crypto comes from. Which rule sends those receive jobs
inline (job size, the moment a job closes) was not measured; that is the
next thing to look at, not a trim policy.

## 6. What this says

Leaving all the work to helpers helps a little when several owners are
saturated and a spare worker exists (4 peers at W = 5, 2-vCPU guests) and
hurts where helpers are already busy (W = 2, 4-vCPU guests). For one flow
it cannot help as built, because the receive crypto it would move is run
inline (§5). Pinning loses: the scheduler's own placement is better than
one hardware thread per core here.
