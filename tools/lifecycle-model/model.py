"""Reference model of the Feature 3 lifecycle automaton.

Written from docs/features/03-peer-lifecycle-and-timers.md (sections 2,
3.1 and 4, with 4.7's exact evaluation order) and nothing else: not from
the C++. The differential test (replay.py) feeds both the same inputs and
requires identical actions and deadlines.

Times are integers in nanoseconds; None is "never" (below every time).
Actions are strings, the same spelling the C++ trace dumper prints.
"""

from __future__ import annotations

from dataclasses import dataclass, field

S = 1_000_000_000
MS = 1_000_000

# Section 2.
REKEY_AFTER_TIME = 120 * S
REJECT_AFTER_TIME = 180 * S
REKEY_TIMEOUT = 5 * S
JITTER_MAX = 333 * MS
KEEPALIVE_TIMEOUT = 10 * S
STALE_AFTER = KEEPALIVE_TIMEOUT + REKEY_TIMEOUT
MAX_RETRIES = 18
ZERO_AFTER = 3 * REJECT_AFTER_TIME
UNRESPONSIVE_AFTER = 2
BACKOFF = (10 * S, 20 * S, 30 * S)

WAKE_RX = 1
WAKE_TX = 2

DISABLED, ON_DEMAND, ALWAYS_ON = "disabled", "on_demand", "always_on"
P_DISABLED, P_IDLE, P_CONNECTING, P_ESTABLISHED, P_REKEYING = (
    "disabled", "idle", "connecting", "established", "rekeying")
KEYED = (P_ESTABLISHED, P_REKEYING)


def later(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def plus(t, d):
    return None if t is None else t + d


def after(a, b):
    """a > b, with None below every time."""
    if a is None:
        return False
    return b is None or a > b


def jitter(r):
    return (r * JITTER_MAX) // 65536


def backoff(k, r):
    base = BACKOFF[min(k, len(BACKOFF)) - 1]
    return base + ((base // 4) * r) // 65536


@dataclass
class Keys:
    usable: bool = False
    created: int | None = None
    we_initiated: bool = False


@dataclass
class Observed:
    endpoint: bool = False
    key: Keys = field(default_factory=Keys)
    rx_any: int | None = None
    rx_data: int | None = None
    tx_data: int | None = None
    tx_first_since_rx: int | None = None


@dataclass
class Input:
    kind: str
    intent: str = DISABLED
    cause: str = "staged"
    reason: str = "no_endpoint"
    wake: int = 0
    epoch: int = 0


@dataclass
class State:
    persistent_keepalive_s: int = 0
    probe_after_s: int = 30
    intent: str = DISABLED
    phase: str = P_DISABLED
    unresponsive: bool = False
    unresponsive_since: int | None = None
    epoch: int = 0
    attempts: int = 0
    backoff_k: int = 0
    retrying: bool = False
    last_init: int | None = None
    next_retry: int | None = None
    last_derived: int | None = None
    last_ka_sent: int | None = None
    last_hs_seen: int | None = None
    stale_for: int | None = None
    stale_jitter_ms: int = 0
    ka_from: int | None = None
    lastminute_sent: bool = False
    staged_demand: bool = False
    slots_residue: bool = False
    pending_residue: bool = False
    wake_wanted: int = 0


class InvariantFailure(Exception):
    pass


# The order of §4.4's table.
CONDITIONS = ("expiry", "zero_slots", "zero_pending", "retry", "stale", "probe",
              "passive_keepalive", "persistent_keepalive", "keepalive_demand")


class Step:
    def __init__(self, s: State, now: int, o: Observed, entropy: list[int]):
        self.s, self.now, self.o = s, now, o
        self.entropy = list(entropy)
        self.used = 0
        self.actions: list[str] = []
        self.deadline = None

    # --- helpers -------------------------------------------------------------

    def draw(self):
        if self.used >= 16:
            raise InvariantFailure("more than 16 draws in one step")
        r = self.entropy[self.used]
        self.used += 1
        return r

    def act(self, a):
        self.actions.append(a)

    def usable(self):
        k = self.o.key
        return k.usable and k.created is not None and self.now - k.created < REJECT_AFTER_TIME

    def sent(self):
        return later(later(self.o.tx_data, self.s.last_ka_sent), self.s.last_init)

    def heard(self):
        return later(self.o.rx_any, self.s.last_hs_seen)

    def purge(self):
        self.act("purge_staged")
        self.s.staged_demand = False

    def set_wake(self, bits):
        self.act(f"set_wake:{bits}")
        self.s.wake_wanted |= bits

    def keepalive_peer(self):
        s = self.s
        return s.intent == ON_DEMAND and self.o.endpoint and s.persistent_keepalive_s > 0

    # --- §4.5 definitions ------------------------------------------------------

    def send(self, retry):
        s = self.s
        self.act("request_initiation:" + ("retry" if retry else "first"))
        s.last_init = self.now
        s.pending_residue = True
        s.next_retry = self.now + REKEY_TIMEOUT + jitter(self.draw())
        s.retrying = True

    def hold_back(self):
        s = self.s
        r = self.draw()
        limit = s.last_init + REKEY_TIMEOUT
        if not s.retrying or s.next_retry < limit:
            s.next_retry = limit + jitter(r)
        s.retrying = True

    def rate_open(self):
        return self.s.last_init is None or self.now >= self.s.last_init + REKEY_TIMEOUT

    def init(self):
        """Returns False when the peer has no endpoint."""
        s = self.s
        if not self.o.endpoint:
            self.act("count:no_endpoint")
            self.purge()
            return False
        s.attempts = 0
        s.backoff_k = 0
        if self.rate_open():
            self.send(False)
        else:
            self.hold_back()
        return True

    def retry(self):
        """Returns True when an initiation was sent."""
        s = self.s
        if not self.rate_open():
            self.hold_back()
            return False
        s.attempts += 1
        self.act("clear_source_address")
        self.send(True)
        return True

    def responded(self):
        s = self.s
        s.last_hs_seen = self.now
        s.last_derived = self.now
        s.last_init = self.now
        s.slots_residue = True
        if not s.wake_wanted & WAKE_RX:
            self.set_wake(WAKE_RX)

    def complete(self):
        s = self.s
        came_from = s.phase
        s.attempts = 0
        s.backoff_k = 0
        s.lastminute_sent = False
        s.last_derived = self.now
        s.slots_residue = True
        s.retrying = False
        s.staged_demand = False
        self.act("ring_doorbells")
        if s.unresponsive:
            s.unresponsive = False
            self.act("emit:recovered:none")
        if came_from in (P_IDLE, P_CONNECTING):
            self.act("emit:up:none")
        s.phase = P_ESTABLISHED

    def settle(self):
        s = self.s
        if s.phase != P_CONNECTING or s.retrying:
            return
        self.purge()
        s.attempts = 0
        s.backoff_k = 0
        s.phase = P_IDLE
        if s.intent == ALWAYS_ON and self.o.endpoint:
            self.init()
            s.phase = P_CONNECTING

    # --- inputs --------------------------------------------------------------------

    def handle(self, i: Input):
        s = self.s
        k = i.kind
        if k == "set_intent":
            self.set_intent(i.intent)
        elif k == "handshake_wanted":
            self.handshake_wanted(i.cause)
        elif k in ("initiator_complete", "responder_complete", "handshake_failed"):
            if i.epoch != s.epoch or s.phase == P_DISABLED:
                self.act("count:stale_result")
                return
            if k == "initiator_complete":
                s.last_hs_seen = self.now
                self.complete()
                self.act("send_keepalive:src")
                s.last_ka_sent = self.now
            elif k == "responder_complete":
                self.responded()
                if s.phase == P_IDLE:
                    s.phase = P_CONNECTING
            else:
                self.handshake_failed(i.reason)
        elif k == "handshake_seen":
            if s.phase != P_DISABLED:
                s.last_hs_seen = self.now
        elif k == "next_promoted":
            if s.phase != P_DISABLED:
                self.complete()
        elif k == "activity":
            s.wake_wanted &= ~i.wake
        elif k == "deadline":
            pass
        elif k in ("time_jump", "path_changed"):
            if s.phase != P_DISABLED:
                self.fan_out(k == "path_changed")
        else:
            raise ValueError(k)

    def set_intent(self, x):
        s = self.s
        if x == s.intent:
            return
        s.epoch = (s.epoch + 1) & 0xFFFF_FFFF
        was = s.intent
        s.intent = x
        if x == DISABLED:
            self.act("disable_peer")
            self.purge()
            self.act("emit:disabled:none")
            s.phase = P_DISABLED
            s.retrying = False
            s.slots_residue = False
            s.pending_residue = False
            s.unresponsive = False
            s.wake_wanted = 0
            s.attempts = 0
            s.backoff_k = 0
            return
        if was == DISABLED:
            self.act("enable_peer")
            if x == ALWAYS_ON and self.o.endpoint:
                self.init()
                s.phase = P_CONNECTING
            else:
                self.set_wake(WAKE_RX | WAKE_TX)
                s.phase = P_IDLE
            return
        if (x == ALWAYS_ON and not self.usable() and self.o.endpoint
                and s.phase in (P_IDLE, P_CONNECTING)):
            self.init()
            s.phase = P_CONNECTING

    def handshake_wanted(self, cause):
        s = self.s
        if s.phase == P_DISABLED:
            return
        if cause == "staged":
            s.staged_demand = True
        if s.phase == P_IDLE and cause == "staged":
            if self.init():
                s.phase = P_CONNECTING
        elif s.phase == P_CONNECTING and cause == "staged":
            self.init()
        elif s.phase == P_ESTABLISHED and not self.rate_open():
            # §4.5: a rekey request under REKEY_TIMEOUT after the last
            # initiation is stale and dropped (decision 0034 E2).
            pass
        elif s.phase == P_ESTABLISHED and cause == "rekey_send":
            if self.init():
                s.phase = P_REKEYING
        elif s.phase == P_ESTABLISHED and cause == "rekey_recv" and not s.lastminute_sent:
            s.lastminute_sent = True
            if self.init():
                s.phase = P_REKEYING

    def handshake_failed(self, reason):
        s = self.s
        if reason == "no_endpoint":
            self.purge()
            self.act("count:no_endpoint")
            s.retrying = False
            s.phase = P_ESTABLISHED if self.usable() else P_IDLE
        elif reason == "slab_full":
            self.act("count:slab_full")
        else:
            self.act("count:stale_result")

    def fan_out(self, path_changed):
        s = self.s
        if path_changed:
            self.act("clear_source_address")
        if not self.usable():
            if s.intent == ALWAYS_ON and self.o.endpoint:
                self.init()
                if s.phase == P_IDLE:
                    s.phase = P_CONNECTING
            return
        self.act("send_keepalive:endpoint")
        s.last_ka_sent = self.now
        heard = self.heard()
        if s.intent == ALWAYS_ON and (heard is None or self.now - heard >= STALE_AFTER):
            if self.init() and s.phase == P_ESTABLISHED:
                s.phase = P_REKEYING

    # --- §4.4 conditions ------------------------------------------------------------

    def conditions(self):
        s, o, now = self.s, self.o, self.now
        at = dict.fromkeys(CONDITIONS)
        wake = 0
        if s.phase == P_DISABLED:
            return at, wake
        key = self.usable()
        keyed = s.phase in KEYED
        if keyed:
            at["expiry"] = o.key.created + REJECT_AFTER_TIME if key else now
        if s.slots_residue and not keyed:
            at["zero_slots"] = plus(s.last_derived, ZERO_AFTER)
        if s.pending_residue:
            at["zero_pending"] = plus(s.last_init, ZERO_AFTER)
        if s.retrying and s.phase in (P_CONNECTING, P_REKEYING):
            at["retry"] = s.next_retry
        if s.phase == P_ESTABLISHED and key:
            heard = self.heard()
            if after(o.tx_first_since_rx, heard):
                if s.stale_for != o.tx_first_since_rx:
                    s.stale_for = o.tx_first_since_rx
                    s.stale_jitter_ms = jitter(self.draw()) // MS
                if o.endpoint:
                    at["stale"] = o.tx_first_since_rx + STALE_AFTER + s.stale_jitter_ms * MS
            else:
                wake |= WAKE_TX
            if s.intent == ALWAYS_ON and s.probe_after_s > 0 and o.endpoint:
                at["probe"] = plus(later(heard, s.last_derived), s.probe_after_s * S)
        if keyed and key:
            sent = self.sent()
            if o.rx_data is not None and (sent is None or o.rx_data >= sent):
                if (s.ka_from is None or (sent is not None and s.ka_from < sent)
                        or s.ka_from > o.rx_data):
                    s.ka_from = o.rx_data
                at["passive_keepalive"] = s.ka_from + KEEPALIVE_TIMEOUT
                wake |= WAKE_TX
            else:
                wake |= WAKE_RX
            if s.persistent_keepalive_s > 0:
                at["persistent_keepalive"] = (
                    now if sent is None else sent + s.persistent_keepalive_s * S)
        if s.phase == P_IDLE and self.keepalive_peer() and not key:
            sent = self.sent()
            at["keepalive_demand"] = now if sent is None else sent + s.persistent_keepalive_s * S
        if s.unresponsive:
            wake |= WAKE_RX
        return at, wake

    def fire(self, c):
        s = self.s
        if c == "expiry":
            if s.phase == P_REKEYING:
                s.unresponsive = False
                self.act("emit:down:key_expired")
                s.phase = P_CONNECTING
                return
            s.unresponsive = False
            demand = s.intent == ALWAYS_ON or s.staged_demand or self.keepalive_peer()
            if not demand:
                s.phase = P_IDLE
                return
            self.act("emit:down:key_expired")
            s.phase = P_CONNECTING if self.init() else P_IDLE
        elif c == "zero_slots":
            self.act("zero_keys:slots")
            s.slots_residue = False
            self.settle()
        elif c == "zero_pending":
            self.act("zero_keys:pending")
            s.pending_residue = False
            self.settle()
        elif c == "retry":
            self.retry_due()
        elif c == "stale":
            self.act("clear_source_address")
            if self.init():
                s.phase = P_REKEYING
        elif c == "probe":
            if self.init():
                s.phase = P_REKEYING
        elif c in ("passive_keepalive", "persistent_keepalive"):
            self.act("send_keepalive:endpoint")
            s.last_ka_sent = self.now
            k = self.o.key
            if (s.phase == P_ESTABLISHED and k.we_initiated
                    and self.now - k.created > REKEY_AFTER_TIME):
                if self.init():
                    s.phase = P_REKEYING
        elif c == "keepalive_demand":
            if self.init():
                s.phase = P_CONNECTING

    def retry_due(self):
        s = self.s
        if s.backoff_k > 0:
            if self.retry():
                s.backoff_k = min(s.backoff_k + 1, len(BACKOFF))
                s.next_retry = self.now + backoff(s.backoff_k, self.draw())
            return
        if s.attempts <= MAX_RETRIES:
            sent = self.retry()
            if (sent and s.phase == P_REKEYING and s.attempts == UNRESPONSIVE_AFTER
                    and not s.unresponsive):
                s.unresponsive = True
                s.unresponsive_since = self.now
                self.act("emit:unresponsive:none")
            return
        if s.intent == ALWAYS_ON:
            s.backoff_k = 1
            s.next_retry = self.now + backoff(1, self.draw())
            return
        s.retrying = False
        if s.phase == P_CONNECTING:
            self.purge()
            self.act("count:attempts_exhausted")
            s.phase = P_IDLE
        else:
            s.phase = P_ESTABLISHED

    # --- §4.7 evaluation --------------------------------------------------------------

    def evaluate(self):
        s = self.s
        if s.phase == P_DISABLED:
            return
        for _ in range(8):
            if s.unresponsive and after(self.heard(), s.unresponsive_since):
                s.unresponsive = False
                self.act("emit:recovered:none")
            at, wake = self.conditions()
            due = next((c for c in CONDITIONS if at[c] is not None and self.now >= at[c]), None)
            if due is not None:
                self.fire(due)
                continue
            armed = [t for t in at.values() if t is not None]
            self.deadline = min(armed) if armed else None
            want = wake & ~s.wake_wanted
            if want:
                self.set_wake(want)
            return
        raise InvariantFailure("more than 8 evaluation rounds")


def step(s: State, i: Input, now: int, o: Observed, entropy: list[int]):
    st = Step(s, now, o, entropy)
    st.handle(i)
    st.evaluate()
    return st.actions, st.deadline
