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
        if (a == "--test-ephemeral") {
            out.hooks.ephemeral_file = std::string(value("a file"));
            continue;
        }
        if (a == "--test-fail-call") {
            out.hooks.fail_call = number("a call number");
            continue;
        }
        if (a == "--test-wedge-worker") {
            out.hooks.wedge_worker = static_cast<u32>(number("a worker number"));
            continue;
        }
        if (a == "--test-wedge-after-ms") {
            out.hooks.wedge_after_ms = number("milliseconds");
            continue;
        }
        if (a == "--test-null-aead") {
            out.hooks.null_aead = true;
            continue;
        }
        if (a == "--test-steal-always") {
            out.hooks.steal_always = true;
            continue;
        }
        if (a == "--test-stall-peer") {
            out.hooks.stall_peer = static_cast<u32>(number("a peer number"));
            continue;
        }
        if (a == "--test-stall-ms") {
            out.hooks.stall_ms = number("milliseconds");
            continue;
        }
        if (a == "--test-wedge-for-ms") {
            out.hooks.wedge_for_ms = number("milliseconds");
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
