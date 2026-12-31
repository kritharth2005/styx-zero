#include "hooks.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"

#include <array>
#include <charconv>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace styx::testhooks {

namespace {

// One --test-* option into h; false when a is not one.
template <class Value, class Number>
bool apply_hook(std::string_view a, Value const& value, Number const& number, HookOptions& h)
{
    if (a == "--test-ephemeral") {
        h.ephemeral_file = std::string(value("a file"));
        return true;
    }
    if (a == "--test-fail-call") {
        h.fail_call = number("a call number");
        return true;
    }
    if (a == "--test-wedge-worker") {
        h.wedge_worker = static_cast<u32>(number("a worker number"));
        return true;
    }
    if (a == "--test-wedge-after-ms") {
        h.wedge_after_ms = number("milliseconds");
        return true;
    }
    if (a == "--test-null-aead") {
        h.null_aead = true;
        return true;
    }
    if (a == "--test-steal-always") {
        h.steal_always = true;
        return true;
    }
    if (a == "--test-stall-peer") {
        h.stall_peer = static_cast<u32>(number("a peer number"));
        return true;
    }
    if (a == "--test-stall-ms") {
        h.stall_ms = number("milliseconds");
        return true;
    }
    if (a == "--test-nonce-log") {
        h.nonce_log = std::string(value("a file"));
        return true;
    }
    if (a == "--test-churn-every") {
        h.churn_every_s = static_cast<u32>(number("seconds"));
        return true;
    }
    if (a == "--test-churn-count") {
        h.churn_count = static_cast<u32>(number("a count"));
        return true;
    }
    if (a == "--test-send-hello") {
        h.hello_every_s = static_cast<u32>(number("seconds"));
        return true;
    }
    if (a == "--test-fixed-path") {
        h.fixed_path = static_cast<u32>(number("an MTU"));
        return true;
    }
    if (a == "--test-pmtu-raise") {
        h.pmtu_raise_s = static_cast<u32>(number("seconds"));
        return true;
    }
    if (a == "--test-path-change-on-hup") {
        h.path_change_on_hup = true;
        return true;
    }
    if (a == "--test-flow-order") {
        h.flow_order = true;
        return true;
    }
    if (a == "--test-wedge-for-ms") {
        h.wedge_for_ms = number("milliseconds");
        return true;
    }
    return false;
}

} // namespace

SplitArgs split_args(std::span<char* const> argv)
{
    SplitArgs out;
    for (usize i = 0; i < argv.size(); ++i) {
        std::string_view const a = argv[i];
        if (i == 0) {
            out.engine_argv.push_back(argv[i]);
            continue;
        }
        auto const value = [&](std::string_view what) -> std::string_view {
            if (i + 1 >= argv.size()) {
                throw std::runtime_error(std::string(a) + " needs " + std::string(what));
            }
            return argv[++i];
        };
        auto const number = [&](std::string_view what) -> u64 {
            std::string_view const v = value(what);
            u64 n = 0;
            auto const [end, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
            if (ec != std::errc{} || end != v.data() + v.size()) {
                throw std::runtime_error(std::string(a) + " needs " + std::string(what));
            }
            return n;
        };
        if (apply_hook(a, value, number, out.hooks)) {
            continue;
        }
        out.engine_argv.push_back(argv[i]);
    }
    return out;
}

void EphemeralRandom::fix_next_ephemeral(std::array<u8, 32> const& k) noexcept
{
    ephemeral_ = k;
    fixed_ = true;
}

void EphemeralRandom::fill(std::span<u8> out) noexcept
{
    if (fixed_ && out.size() == ephemeral_.size()) {
        std::memcpy(out.data(), ephemeral_.data(), out.size());
        crypto::zeroize(ephemeral_); // invariant 6: never memset for key bytes
        fixed_ = false;
        return;
    }
    system_.fill(out);
}

} // namespace styx::testhooks
