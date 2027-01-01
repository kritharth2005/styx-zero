#pragma once

// Feature 6 §9: the path MTU automaton against a simulated path. A trace is
// chosen from a seed: sizes, the true path MTU, losses, delayed, duplicated
// and stale acks, restarts, idle periods and disables. The property test
// checks §9's properties on it; the dumper writes it for tools/pmtu-model.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/pmtu/automaton.hpp"

#include <algorithm>
#include <string>
#include <vector>

namespace styx::pmtu::testing {

struct Rng {
    u64 x;
    u64 next() noexcept
    {
        x += 0x9e3779b97f4a7c15ULL;
        u64 z = x;
        z = (z ^ (z >> 30U)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27U)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31U);
    }
    u64 below(u64 n) noexcept { return next() % n; }
    bool chance(u64 one_in) noexcept { return below(one_in) == 0; }
};

inline constexpr MonoTime t0{1'000 * ns_per_s};

class Sim {
public:
    // NOLINTBEGIN(cppcoreguidelines-prefer-member-initializer): drawn in order
    explicit Sim(u64 seed)
        : rng_{seed}
    {
        high_ = static_cast<u16>(24 + rng_.below(40)); // 24..63, sizes scaled down
        low_ = std::min<u16>(32, high_);
        path_ = static_cast<u16>(12 + rng_.below(60));
        rtt_ = static_cast<i64>(1 + rng_.below(800)) * ns_per_ms;
        loss_one_in_ = rng_.chance(3) ? 0 : 2 + rng_.below(8);
    }
    // NOLINTEND(cppcoreguidelines-prefer-member-initializer)

    void record_to(std::string* out) noexcept { out_ = out; }
    [[nodiscard]] std::string const& violation() const noexcept { return bad_; }
    [[nodiscard]] State const& state() const noexcept { return s_; }

    void run(u64 inputs)
    {
        if (out_ != nullptr) {
            *out_ += "peer\n";
        }
        o_.session = true;
        feed(Input{.kind = InputKind::configure,
                   .auto_mode = !rng_.chance(8),
                   .high = high_,
                   .low = low_});
        feed(Input{.kind = InputKind::connected});
        for (u64 i = 0; i < inputs && bad_.empty(); ++i) {
            advance();
        }
    }

private:
    struct Pending {
        MonoTime at;
        u64 token;
        u16 size;
    };

    void advance()
    {
        // The next event: a deadline, an ack, or a scripted change.
        MonoTime next = deadline_;
        for (Pending const& p : acks_) {
            if (next == never || p.at < next) {
                next = p.at;
            }
        }
        MonoTime const script = now_ + static_cast<i64>(1 + rng_.below(90'000)) * ns_per_ms;
        if (next == never || script < next || rng_.chance(40)) {
            now_ = std::max(now_, script);
            scripted();
            return;
        }
        now_ = std::max(now_, next);
        traffic();
        auto it = std::ranges::find_if(acks_, [&](Pending const& p) { return p.at <= now_; });
        if (it != acks_.end()) {
            Pending const p = *it;
            acks_.erase(it);
            if (p.token == s_.token && p.size == s_.size) {
                confirmed_.push_back(p.size); // a valid ack for the outstanding request
            }
            feed(Input{.kind = InputKind::ack, .size = p.size, .token = p.token});
            return;
        }
        feed(Input{.kind = InputKind::deadline});
    }

    void traffic() noexcept
    {
        if (sending_ && o_.session) {
            o_.tx_data = now_;
        }
    }

    void scripted()
    {
        traffic();
        switch (rng_.below(12)) {
        case 0:
            sending_ = !sending_;
            traffic();
            feed(Input{.kind = InputKind::deadline});
            break;
        case 1: // a new path, maybe a new HIGH
            path_ = static_cast<u16>(12 + rng_.below(60));
            if (rng_.chance(2)) {
                high_ = static_cast<u16>(24 + rng_.below(40));
                low_ = std::min<u16>(32, high_);
            }
            feed(Input{.kind = InputKind::restart, .high = high_, .low = low_});
            break;
        case 2:
            if (rng_.chance(4)) {
                disabled_ = true;
                o_.session = false;
                feed(Input{.kind = InputKind::disable});
            } else if (disabled_ || !o_.session) {
                disabled_ = false;
                o_.session = true;
                feed(Input{.kind = InputKind::connected});
            }
            break;
        case 3: // an ack with a wrong token (late acks cover stale ones)
            feed(Input{.kind = InputKind::ack,
                       .size = rng_.chance(2) ? s_.size : static_cast<u16>(rng_.below(70)),
                       .token = s_.token + 1 + rng_.below(3)});
            break;
        case 4:
            path_ = static_cast<u16>(12 + rng_.below(60)); // shrinks or grows silently
            feed(Input{.kind = InputKind::deadline});
            break;
        default:
            feed(Input{.kind = InputKind::deadline});
            break;
        }
    }

    void feed(Input in)
    {
        in.fresh = rng_.next();
        if (out_ != nullptr) {
            *out_ += "in " + std::to_string(static_cast<int>(in.kind)) + " " +
                     std::to_string(in.auto_mode ? 1 : 0) + " " + std::to_string(in.high) + " " +
                     std::to_string(in.low) + " " + std::to_string(in.size) + " " +
                     std::to_string(in.token) + " " + std::to_string(in.fresh) + " " +
                     std::to_string(now_.ns) + " " + std::to_string(o_.session ? 1 : 0) + " " +
                     time(o_.tx_data) + "\n";
        }
        StepResult const r = step(s_, in, now_, o_);
        deadline_ = r.deadline;
        std::string line = "out " + time(r.deadline);
        for (Action const& a : r.actions) {
            line += " " + act(a);
            handle(a);
        }
        if (out_ != nullptr) {
            *out_ += line + "\n";
        }
        check(r);
    }

    void handle(Action const& a)
    {
        switch (a.kind) {
        case ActionKind::send_hello:
        case ActionKind::send_probe:
            if (disabled_) {
                bad_ = "a request after Disabled";
            }
            if (o_.tx_data == never) {
                bad_ = "a request before any data";
            }
            if ((loss_one_in_ != 0 && rng_.chance(loss_one_in_)) || a.size > path_) {
                return;
            }
            acks_.push_back(Pending{.at = now_ + delay(), .token = a.token, .size = a.size});
            if (rng_.chance(10)) {
                acks_.push_back(Pending{.at = now_ + delay(), .token = a.token, .size = a.size});
            }
            break;
        case ActionKind::phase:
            if (static_cast<Phase>(a.arg) == Phase::hello ||
                static_cast<Phase>(a.arg) == Phase::off) {
                confirmed_.clear();
            }
            break;
        default:
            break;
        }
    }

    // §9: E within HIGH, and once Settled within a size acked in this g.
    void check(StepResult const& r)
    {
        if (s_.e > s_.high) {
            bad_ = "E above HIGH";
        }
        if (s_.phase == Phase::settled && std::ranges::find(confirmed_, s_.e) == confirmed_.end()) {
            bad_ = "Settled on a size not confirmed in this g";
        }
        if (r.deadline != never && r.deadline < now_) {
            bad_ = "a deadline in the past";
        }
        if (s_.phase == Phase::search || (s_.phase == Phase::hello && !s_.waiting)) {
            if (++busy_ > 400) {
                bad_ = "the search did not end";
            }
        } else {
            busy_ = 0;
        }
    }

    i64 delay() noexcept
    {
        // Mostly the round trip; sometimes late enough to be reordered or stale.
        return rng_.chance(6) ? rtt_ * static_cast<i64>(2 + rng_.below(6)) : rtt_;
    }

    static std::string time(MonoTime t) { return t == never ? "never" : std::to_string(t.ns); }

    static std::string act(Action const& a)
    {
        switch (a.kind) {
        case ActionKind::send_hello:
            return "hello:" + std::to_string(a.token);
        case ActionKind::send_probe:
            return "probe:" + std::to_string(a.size) + ":" + std::to_string(a.token);
        case ActionKind::set_mtu:
            return "mtu:" + std::to_string(a.size) + ":" + (a.flag ? "1" : "0");
        case ActionKind::count:
            if (a.arg == 0) {
                return "count:probe";
            }
            return a.arg == 1 ? "count:loss" : "count:blackhole";
        case ActionKind::phase:
            return std::string("phase:") + phase_name(static_cast<Phase>(a.arg));
        }
        return "?";
    }

    Rng rng_;
    State s_{};
    Observed o_{};
    MonoTime now_ = t0;
    MonoTime deadline_ = never;
    u16 high_ = 0;
    u16 low_ = 0;
    u16 path_ = 0;
    i64 rtt_ = 0;
    u64 loss_one_in_ = 0;
    bool sending_ = true;
    bool disabled_ = false;
    u64 busy_ = 0;
    std::vector<Pending> acks_;
    std::vector<u16> confirmed_;
    std::string* out_ = nullptr;
    std::string bad_;
};

} // namespace styx::pmtu::testing
