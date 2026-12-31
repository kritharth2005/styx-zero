#include "styx/pmtu/automaton.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <algorithm>

namespace styx::pmtu {
namespace {

// One evaluation: the state, the actions so far and the step's fresh token.
class Step {
public:
    Step(State& s, MonoTime now, Observed const& o, u64 fresh) noexcept
        : s_(&s)
        , now_(now)
        , o_(&o)
        , fresh_(fresh)
    {
    }

    void run(Input const& in) noexcept
    {
        switch (in.kind) {
        case InputKind::configure:
            configure(in);
            break;
        case InputKind::connected:
            if (s_->auto_mode && (s_->phase == Phase::off || s_->phase == Phase::stock)) {
                enter_hello();
            }
            break;
        case InputKind::restart:
            set_sizes(in);
            if (s_->phase != Phase::off) {
                enter_hello();
            }
            break;
        case InputKind::disable:
            enter(Phase::off);
            break;
        case InputKind::ack:
            if (s_->size != 0 && in.token == s_->token && in.size == s_->size) {
                success();
            }
            break;
        case InputKind::deadline:
            break;
        }
        timers();
        publish();
    }

    [[nodiscard]] StepResult result() const noexcept
    {
        StepResult r{.actions = acts_, .deadline = never};
        auto arm = [&](MonoTime t) {
            if (t != never && (r.deadline == never || t < r.deadline)) {
                r.deadline = t;
            }
        };
        if (s_->waiting) { // 0075: the poll grows with the wait, so early data is seen soon
            arm(now_ + std::clamp(now_ - s_->since, wait_poll_min_ns, wait_poll_ns));
        }
        if (s_->size != 0) {
            arm(s_->timeout_at);
        }
        if (s_->size == 0 && (s_->phase == Phase::settled || s_->phase == Phase::small)) {
            arm(s_->check_at);
            arm(s_->raise_at);
        }
        return r;
    }

private:
    void set_sizes(Input const& in) noexcept
    {
        STYX_ASSERT(in.low <= in.high);
        STYX_ASSERT(in.low >= hello_size);
        s_->high = in.high;
        s_->low = in.low;
    }

    void configure(Input const& in) noexcept
    {
        bool const changed = in.high != s_->high || in.low != s_->low;
        set_sizes(in);
        s_->auto_mode = in.auto_mode;
        if (!s_->auto_mode) {
            if (s_->phase != Phase::off) {
                enter(Phase::off);
            }
        } else if (s_->phase == Phase::off) {
            if (o_->session) {
                enter_hello();
            }
        } else if (changed) {
            enter_hello();
        }
    }

    void enter(Phase p) noexcept
    {
        if (p == Phase::off || p == Phase::hello) {
            ++s_->g;
            s_->lo = 0;
            s_->rtt = 0;
        }
        s_->phase = p;
        s_->hi = 0;
        s_->size = 0;
        s_->tries = 0;
        s_->waiting = false;
        s_->raising = false;
        s_->since = now_;
        s_->timeout_at = never;
        s_->check_at = never;
        s_->raise_at = never;
        acts_.push(Action{.kind = ActionKind::phase, .arg = static_cast<u8>(p)});
    }

    void enter_hello() noexcept
    {
        enter(Phase::hello);
        s_->waiting = true;
    }

    void settle() noexcept
    {
        enter(Phase::settled);
        s_->check_at = now_ + verify_every_ns;
        s_->raise_at = s_->lo < s_->high ? now_ + s_->raise_every : never;
    }

    void request(u16 size) noexcept
    {
        STYX_ASSERT(!sent_); // at most one request per step
        sent_ = true;
        if (size != s_->size) {
            s_->tries = 0;
        }
        s_->size = size;
        s_->token = fresh_;
        ++s_->tries;
        s_->sent_at = now_;
        s_->timeout_at = now_ + std::max(min_probe_timeout_ns, 2 * s_->rtt);
        if (s_->phase == Phase::hello) {
            acts_.push(Action{.kind = ActionKind::send_hello, .size = hello_size, .token = fresh_});
        } else {
            acts_.push(Action{.kind = ActionKind::send_probe, .size = size, .token = fresh_});
            acts_.push(Action{.kind = ActionKind::count, .arg = static_cast<u8>(Counter::probe)});
        }
    }

    // §6 search order: HIGH, then LOW, then bisect until < 8 bytes apart.
    void next() noexcept
    {
        bool const closed = s_->hi != 0 && s_->hi - s_->lo < close_enough;
        if (s_->lo != 0 && (s_->lo >= s_->high || closed)) {
            settle();
        } else if (s_->hi == 0) {
            request(s_->high);
        } else if (s_->lo != 0) {
            request(static_cast<u16>(s_->lo + ((s_->hi - s_->lo) / 2)));
        } else if (s_->hi > s_->low) {
            request(s_->low);
        } else {
            enter(Phase::small);
            s_->check_at = now_ + small_retry_ns;
        }
    }

    void success() noexcept
    {
        u16 const size = s_->size;
        s_->size = 0;
        s_->tries = 0;
        s_->timeout_at = never;
        switch (s_->phase) {
        case Phase::hello:
            s_->rtt = now_ - s_->sent_at;
            enter(Phase::search);
            next();
            break;
        case Phase::search:
            s_->lo = std::max(s_->lo, size);
            next();
            break;
        default: // settled: the verify passed
            break;
        }
    }

    void timeout() noexcept
    {
        if (s_->phase != Phase::hello) {
            acts_.push(Action{.kind = ActionKind::count, .arg = static_cast<u8>(Counter::loss)});
        }
        if (s_->tries < max_tries) {
            request(s_->size);
            return;
        }
        u16 const size = s_->size;
        s_->size = 0;
        s_->tries = 0;
        s_->timeout_at = never;
        switch (s_->phase) {
        case Phase::hello:
            enter(Phase::stock);
            break;
        case Phase::search:
            s_->hi = s_->hi == 0 ? size : std::min(s_->hi, size);
            next();
            break;
        default: // settled: the path shrank
            acts_.push(
                Action{.kind = ActionKind::count, .arg = static_cast<u8>(Counter::blackhole)});
            enter_hello();
            break;
        }
    }

    [[nodiscard]] bool sent_since(MonoTime t) const noexcept
    {
        return o_->tx_data != never && o_->tx_data > t;
    }

    void timers() noexcept
    {
        if (s_->phase == Phase::small && now_ >= s_->check_at) {
            enter_hello();
        }
        if (s_->waiting) {
            if (o_->session && o_->tx_data != never && o_->tx_data >= s_->since) {
                s_->waiting = false;
                request(hello_size);
            }
            return;
        }
        if (s_->size != 0) {
            if (now_ >= s_->timeout_at) {
                timeout();
            }
            return;
        }
        if (s_->phase != Phase::settled) {
            return;
        }
        if (now_ >= s_->check_at) {
            bool const due = sent_since(s_->check_at + -verify_every_ns);
            s_->check_at = now_ + verify_every_ns;
            if (due) {
                request(s_->lo);
                return;
            }
        }
        if (s_->raise_at != never && now_ >= s_->raise_at) {
            bool const due = sent_since(s_->raise_at + -s_->raise_every);
            s_->raise_at = now_ + s_->raise_every;
            if (due) {
                u16 const lo = s_->lo;
                enter(Phase::search);
                s_->lo = lo;
                s_->raising = true;
                next();
            }
        }
    }

    // Rule 5 as changed by 0071 and 0073: Settled, Small and a raise search use E as settled.
    void publish() noexcept
    {
        u16 e = s_->high;
        bool probing = true;
        switch (s_->phase) {
        case Phase::off:
        case Phase::stock:
            break;
        case Phase::hello:
            e = s_->low;
            break;
        case Phase::search:
            // 0073: a first search's lo is only a lower bound, so no PTB yet.
            e = s_->lo != 0 ? s_->lo : s_->low;
            probing = !s_->raising;
            break;
        case Phase::settled:
            e = s_->lo;
            probing = false;
            break;
        case Phase::small:
            e = s_->low;
            probing = false;
            break;
        }
        if (e != s_->e || probing != s_->probing) {
            s_->e = e;
            s_->probing = probing;
            acts_.push(Action{.kind = ActionKind::set_mtu, .size = e, .flag = probing});
        }
    }

    State* s_;
    MonoTime now_;
    Observed const* o_;
    u64 fresh_;
    ActionList acts_;
    bool sent_ = false;
};

} // namespace

StepResult step(State& s, Input const& in, MonoTime now, Observed const& o) noexcept
{
    Step st(s, now, o, in.fresh);
    st.run(in);
    return st.result();
}

char const* phase_name(Phase p) noexcept
{
    switch (p) {
    case Phase::off:
        return "off";
    case Phase::hello:
        return "hello";
    case Phase::search:
        return "search";
    case Phase::settled:
        return "settled";
    case Phase::small:
        return "small";
    case Phase::stock:
        return "stock";
    }
    return "?";
}

} // namespace styx::pmtu
