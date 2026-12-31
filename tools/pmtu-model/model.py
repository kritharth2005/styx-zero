"""Reference model of the Feature 6 path MTU automaton.

Written from docs/features/06-mtu-and-path-mtu.md section 6 and the rules
of decision 0070, not from the C++. replay.py feeds both the same inputs
and requires identical actions and deadlines. Times are integers in
nanoseconds; None is "never".
"""

from __future__ import annotations

from dataclasses import dataclass

S = 1_000_000_000
MIN_TIMEOUT = 1 * S
WAIT_POLL = 1 * S
WAIT_POLL_MIN = 10_000_000  # 10 ms: the wait poll grows with the wait (0075)
VERIFY = 30 * S
RAISE = 600 * S
SMALL_RETRY = 600 * S
TRIES = 3
CLOSE = 8
HELLO = 16

KINDS = ("configure", "connected", "restart", "disable", "ack", "deadline")


@dataclass
class State:
    phase: str = "off"
    auto: bool = False
    high: int = 0
    low: int = 0
    e: int = 0
    probing: bool = False
    lo: int = 0           # largest size confirmed in this generation
    hi: int = 0           # smallest size failed in this search
    size: int = 0         # outstanding request, 0 for none
    tries: int = 0
    waiting: bool = False
    g: int = 0
    token: int = 0
    since: int | None = None
    sent_at: int | None = None
    timeout_at: int | None = None
    check_at: int | None = None
    raise_at: int | None = None
    rtt: int = 0
    raising: bool = False  # a raise search: keeps the settled size (0070 rule 5)


class Evaluation:
    def __init__(self, s: State, now: int, session: bool, tx_data, fresh: int):
        self.s, self.now, self.session, self.tx, self.fresh = s, now, session, tx_data, fresh
        self.out: list[str] = []
        self.requested = False

    # -- phases --------------------------------------------------------
    def enter(self, phase: str) -> None:
        s = self.s
        if phase in ("off", "hello"):
            s.g += 1
            s.lo = 0
            s.rtt = 0
        s.phase = phase
        s.hi = s.size = s.tries = 0
        s.waiting = s.raising = False
        s.since = self.now
        s.timeout_at = s.check_at = s.raise_at = None
        self.out.append("phase:" + phase)

    def hello(self) -> None:
        self.enter("hello")
        self.s.waiting = True

    def settle(self) -> None:
        self.enter("settled")
        s = self.s
        s.check_at = self.now + VERIFY
        s.raise_at = self.now + RAISE if s.lo < s.high else None

    def small(self) -> None:
        self.enter("small")
        self.s.check_at = self.now + SMALL_RETRY

    # -- requests ------------------------------------------------------
    def request(self, size: int) -> None:
        assert not self.requested
        self.requested = True
        s = self.s
        if size != s.size:
            s.tries = 0
        s.size, s.token = size, self.fresh
        s.tries += 1
        s.sent_at = self.now
        s.timeout_at = self.now + max(MIN_TIMEOUT, 2 * s.rtt)
        if s.phase == "hello":
            self.out.append(f"hello:{self.fresh}")
        else:
            self.out += [f"probe:{size}:{self.fresh}", "count:probe"]

    def candidate(self) -> None:
        s = self.s
        if s.lo == 0:
            if s.hi == 0:
                return self.request(s.high)
            if s.hi > s.low:
                return self.request(s.low)
            return self.small()
        if s.lo >= s.high:
            return self.settle()
        if s.hi == 0:
            return self.request(s.high)
        if s.hi - s.lo < CLOSE:
            return self.settle()
        return self.request(s.lo + (s.hi - s.lo) // 2)

    def acked(self) -> None:
        s = self.s
        size = s.size
        s.size = s.tries = 0
        s.timeout_at = None
        if s.phase == "hello":
            s.rtt = self.now - s.sent_at
            self.enter("search")
            self.candidate()
        elif s.phase == "search":
            s.lo = max(s.lo, size)
            self.candidate()

    def expired(self) -> None:
        s = self.s
        if s.phase != "hello":
            self.out.append("count:loss")
        if s.tries < TRIES:
            return self.request(s.size)
        size = s.size
        s.size = s.tries = 0
        s.timeout_at = None
        if s.phase == "hello":
            self.enter("stock")
        elif s.phase == "search":
            s.hi = size if s.hi == 0 else min(s.hi, size)
            self.candidate()
        else:
            self.out.append("count:blackhole")
            self.hello()

    # -- inputs --------------------------------------------------------
    def sent_after(self, t: int) -> bool:
        return self.tx is not None and self.tx > t

    def timers(self) -> None:
        s = self.s
        if s.waiting:
            if self.session and self.tx is not None and self.tx >= s.since:
                s.waiting = False
                self.request(HELLO)
            return
        if s.size:
            if self.now >= s.timeout_at:
                self.expired()
            return
        if s.phase == "small" and self.now >= s.check_at:
            self.hello()
            return self.timers()
        if s.phase != "settled":
            return
        if self.now >= s.check_at:
            due = self.sent_after(s.check_at - VERIFY)
            s.check_at = self.now + VERIFY
            if due:
                return self.request(s.lo)
        if s.raise_at is not None and self.now >= s.raise_at:
            due = self.sent_after(s.raise_at - RAISE)
            s.raise_at = self.now + RAISE
            if due:
                lo = s.lo
                self.enter("search")
                s.lo = lo
                s.raising = True
                self.candidate()

    def publish(self) -> None:
        s = self.s
        e, probing = {
            "off": (s.high, True), "stock": (s.high, True),
            "hello": (s.low, True),
            "search": (s.lo or s.low, not s.raising),
            "settled": (s.lo, False), "small": (s.low, False),
        }[s.phase]
        if (e, probing) != (s.e, s.probing):
            s.e, s.probing = e, probing
            self.out.append(f"mtu:{e}:{1 if probing else 0}")

    def deadline(self):
        s = self.s
        armed = []
        if s.waiting:
            armed.append(self.now + max(WAIT_POLL_MIN, min(WAIT_POLL, self.now - s.since)))
        if s.size:
            armed.append(s.timeout_at)
        if not s.size and s.phase in ("settled", "small"):
            armed += [t for t in (s.check_at, s.raise_at) if t is not None]
        return min(armed) if armed else None


def step(s: State, kind: str, auto: bool, high: int, low: int, size: int, token: int,
         fresh: int, now: int, session: bool, tx_data):
    ev = Evaluation(s, now, session, tx_data, fresh)
    if kind == "configure":
        changed = (high, low) != (s.high, s.low)
        s.high, s.low, s.auto = high, low, auto
        if not auto:
            if s.phase != "off":
                ev.enter("off")
        elif s.phase == "off":
            if session:
                ev.hello()
        elif changed:
            ev.hello()
    elif kind == "connected":
        if s.auto and s.phase in ("off", "stock"):
            ev.hello()
    elif kind == "restart":
        s.high, s.low = high, low
        if s.phase != "off":
            ev.hello()
    elif kind == "disable":
        ev.enter("off")
    elif kind == "ack":
        if s.size and token == s.token and size == s.size:
            ev.acked()
    ev.timers()
    ev.publish()
    return ev.out, ev.deadline()
