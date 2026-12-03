#pragma once

// Test hooks for styx-engine-testhooks (feature 2 A5, §10). This program
// is the only one that has them: it reads its hook options, removes them
// from the command line, and hands the rest to the same engine::run() that
// styx-engine calls. The styx-engine binary's parser has never heard of
// them, and refuses them as unknown options (CF-1).
//
// Test code: built only when STYX_NETNS_TEST_HOOKS is on, which a Release
// build refuses (tests/engine-testhooks/CMakeLists.txt).

#include "styx/core/types.hpp"
#include "styx/session/random.hpp"

#include <array>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace styx::testhooks {

struct HookOptions {
    // --test-ephemeral FILE: the base64 ephemeral private key for the first
    // initiation, so a transcript can be recomputed by the reference
    // implementation (as tests/netns/peer.cpp does for feature 1 §10.1).
    std::optional<std::string> ephemeral_file;
};

struct SplitArgs {
    HookOptions hooks;
    std::vector<char*> engine_argv; // argv[0] and every non-hook argument, in order
};

// Throws std::runtime_error on a hook option without its value.
SplitArgs split_args(std::span<char* const> argv);

// The system's randomness, except that the first 32-byte draw (the first
// initiation's ephemeral) can be fixed.
class EphemeralRandom final : public session::RandomSource {
public:
    void fix_next_ephemeral(std::array<u8, 32> const& k) noexcept;
    void fill(std::span<u8> out) noexcept override;

private:
    session::SystemRandom system_;
    std::array<u8, 32> ephemeral_{};
    bool fixed_ = false;
};

} // namespace styx::testhooks
