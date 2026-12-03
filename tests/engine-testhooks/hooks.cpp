#include "hooks.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"

#include <array>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace styx::testhooks {

SplitArgs split_args(std::span<char* const> argv)
{
    SplitArgs out;
    for (usize i = 0; i < argv.size(); ++i) {
        std::string_view const a = argv[i];
        if (i > 0 && a == "--test-ephemeral") {
            if (i + 1 >= argv.size()) {
                throw std::runtime_error("--test-ephemeral needs a file");
            }
            out.hooks.ephemeral_file = argv[++i];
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
