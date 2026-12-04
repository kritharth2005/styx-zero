# 0021: Feature 2 M2, clock and timer wheel (Check K2)

**Status:** accepted for M2.
**Date:** 2026-12-04

## Context

Feature 2 M2 delivers §4: the engine clock (`MonoTime` is
`CLOCK_BOOTTIME`) and the hierarchical timer wheel driven by a timerfd.
Check K2 asks whether reading `CLOCK_BOOTTIME` enters the kernel. This
record gives the K2 result and the choices §4.2 leaves open.

## Check K2: `CLOCK_BOOTTIME` is read through the vDSO

**What was checked.** `ClockTest.K2BoottimeIsReadWithoutASystemCall`
(`tests/os/clock_test.cpp`) forks a child, installs a seccomp filter that
makes the `clock_gettime` system call (and `clock_gettime64` on i386) fail
with `EPERM`, and then:

1. calls `syscall(SYS_clock_gettime, CLOCK_BOOTTIME, ...)` directly, which
   must fail with `EPERM` (the filter works);
2. calls the C library's `clock_gettime(CLOCK_MONOTONIC)` and
   `clock_gettime(CLOCK_BOOTTIME)`. A call that succeeds was served by the
   vDSO without entering the kernel.

The test fails if `CLOCK_BOOTTIME` enters the kernel while
`CLOCK_MONOTONIC` does not, which is the case K2's fallback is for. If
neither clock is served by the vDSO (a VM whose clocksource the vDSO
cannot read), using `CLOCK_MONOTONIC` would not help, so the test skips
with a note instead. It runs in every preset, so CI checks the CI
runner's kernel as well.

**Outcome.** On the development host (Linux 7.2.14, clocksource `tsc`),
both clocks are read without a system call. The test passed in every
job of a full local CI run in the `ubuntu:24.04` container, including
the i386 build, where the C library uses `clock_gettime64`.
`rt/clock-boottime` costs 10.9 ns [10.9, 10.9] (50 cycles), the same as
`rt/clock-monotonic` at 11.4 ns [10.9, 11.4] (50 cycles). That is under the roughly 20 ns §0 expects.
The fallback is not needed: workers read `CLOCK_BOOTTIME` once per wakeup
through `os::boottime_now()` (`rt::clock_now()`).

## Timer wheel choices

`styx::rt::TimerWheel` (`src/styx/rt/timer_wheel.{hpp,cpp}`), with
`styx::os::TimerFd` for the control thread's sleep. The control loop that
arms the timerfd to `next_event()` and calls `advance()` comes with the
threads in M3.

- **Placement.** Time is counted in absolute ticks of 2^22 ns. A timer
  due at tick E goes to the lowest level L whose coarse tick, E >> 8L,
  is fewer than 256 coarse ticks ahead of the wheel's, slot
  (E >> 8L) & 255. Above level 0 that is 1 to 255 coarse ticks ahead. So
  the slot of the current coarse tick is always empty at every level,
  and a slot never mixes two coarse ticks. At the start of a coarse tick
  whose slot is occupied, `advance()` re-places that slot's timers, which
  land at least one level lower. Each timer moves at most 3 times.
- **Jumping.** `advance()` finds the next occupied slot on each level with
  the 256-bit bitmaps (count-trailing-zeros). Level 0 is checked first:
  higher levels have events only at multiples of 256 ticks, so they are
  scanned only when level 0 has nothing before the next such boundary.
- **Range.** A deadline at most `timer_max_delay_ns` = 255 x 2^46 ns
  (about 203 days) ahead. §4.2 gives the range as 2^54 ns; the last 1/256
  of it is not usable with the placement above. A larger delay aborts
  (`STYX_ASSERT`). The engine's longest timers are minutes long.
- **Rounding.** A deadline is rounded up to a tick, so a timer never fires
  early and is late by less than one tick plus loop latency. A deadline
  the wheel has already passed fires at the next tick, not inside
  `start()`.
- **`next_event()`** returns the next tick at which `advance()` has work:
  a timer's tick or a cascade boundary, never after the earliest timer.
  So the timerfd can wake the control thread up to 3 extra times per
  timer, once per cascade. With no timer armed it returns nothing and the
  thread sleeps.
- **Callbacks** run inside `advance()` and receive `advance()`'s `now`.
  A timer re-armed from its own callback at `now + d` is placed relative
  to that `now`. A slot is moved to a local list before firing, so
  callbacks can start and cancel any timer, including the ones still due.
- **`TimeJump`** is delivered when `now` is more than 5 s (REKEY_TIMEOUT)
  past the previous `advance()`, before any timer fires. Exactly 5 s is
  not a jump.
- **Lifetime.** A `Timer` must be disarmed before it is destroyed
  (`STYX_ASSERT`), because it does not know its wheel. Destroying the
  wheel disarms every timer still on it.
- **Timerfd.** `TimerFd::arm_at(t)` uses `TFD_TIMER_ABSTIME` on
  `CLOCK_BOOTTIME`. Time 0 is armed as 1 ns, because an all-zero value
  disarms.

## M2 gate

- **Model test.** `TimerWheelProperty.MatchesASortedMultimapModel` runs
  10^6 random start, cancel and advance operations against a sorted
  multimap of due ticks. Delays range from the past to 2^24 ticks, and
  steps range from under one tick to 2-hour suspends. After every advance,
  the set of timers that fired must equal the model's. Each must fire at
  `now` >= its deadline, in tick order, and nothing in the model may be
  overdue (late by at most one tick). About 0.9 s in Debug.
  Four deliberate bugs were each caught:
  - rounding a deadline down, so a timer fires early;
  - never cascading level 1;
  - a bitmap search that does not wrap round;
  - the level choice off by one.

  The first two fail the model comparison. The last two trip the wheel's
  own assertions.
- **Jump test.** `TimerWheelJump.HundredThousandTimersAcrossEightHours`
  spreads 100,000 timers over 8 hours and makes one `advance()` across it.
  All fire. In the release preset the test requires under 10 ms; the
  advance took 4.2 to 5.3 ms here, with the timers in random memory
  order. In a scratch run, `advance()` took 2.5 ms with the timers sorted
  in memory by deadline and 3.9 ms in random order. So about 25 ns per
  timer is the wheel's own work: about 127,000 occupied slots passed and
  up to 3 moves per timer. Random memory order adds the rest.

  The test prints the total and the cost per timer, for example
  `advance: 5.7 ms total, 57.0 ns per timer (100000 timers)`, and records
  both as test properties (`advance_us`, `advance_ns_per_timer`). The
  total is the gate; ns per timer is the figure to compare between
  machines. The 10 ms limit holds on runners up to about 1.9x slower
  than this machine. **If it ever flakes on CI, switch the gate to a
  per-timer bound rather than raising the limit:** a raised total would
  hide a wheel that got slower per timer, while a per-timer bound keeps
  the gate tied to the wheel's own cost.

## Benchmarks (§14)

Run: `build/release/bench/styx_bench --cpu 2`, 2026-12-04. Intel Core
i7-12700H, P-core 2, governor `powersave` with turbo on, not pinned; GCC
16.2.1, Release, `-O3 -DNDEBUG -ffunction-sections -fdata-sections`.
Median [Q1, Q3] over 31 repetitions. 4,096 timers with deadlines spread
over 2 hours.

| Case | Median ns [IQR] | Cycles | §14 target |
|---|---|---|---|
| Start + cancel pair, unarmed timer (`rt/timer-start-cancel`) | 4.7 [4.7, 4.8] per pair | 22 | < 50 ns each: met |
| Restart of an armed timer (`rt/timer-restart`) | 5.4 [5.4, 5.6] | 25 | n/a |
| `CLOCK_BOOTTIME` read (`rt/clock-boottime`) | 10.9 [10.9, 10.9] | 50 | n/a (K2: about 20) |
| `CLOCK_MONOTONIC` read (`rt/clock-monotonic`) | 11.4 [10.9, 11.4] | 50 | n/a |

All four rows made zero heap allocations.
