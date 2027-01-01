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
    // --test-fail-call N: the Nth system call of the fault-point build (1 =
    // the first) fails with EIO (M4 startup fault injection; faults.cpp).
    std::optional<u64> fail_call;
    // --test-wedge-worker I --test-wedge-after-ms MS: worker I stops for
    // good MS milliseconds after its first wakeup (M4 liveness).
    // --test-wedge-for-ms N: it stops for N ms instead, once, then carries
    // on; its socket's receive buffer fills meanwhile (decision 0028).
    std::optional<u32> wedge_worker;
    u64 wedge_after_ms = 0;
    u64 wedge_for_ms = 0; // 0: for good
    // --test-null-aead: data packets skip the AEAD (Feature 5 E1); both
    // ends of the tunnel need it.
    bool null_aead = false;
    // --test-steal-always: Feature 5 §4's StealAlways (J_min = 1, T = 0).
    bool steal_always = false;
    // --test-stall-peer P --test-stall-ms N: a helper that steals peer P's job
    // sleeps N ms first, at most once per 100 ms (Feature 5 §11.3).
    std::optional<u32> stall_peer;
    u64 stall_ms = 10;
    // --test-nonce-log FILE: every sealed counter block (keypair index, first
    // counter, count), written to FILE when the engine stops (Feature 5 §11.2).
    std::optional<std::string> nonce_log;
    // --test-flow-order: check each inner TCP flow's order at the TUN write and
    // log a flow-order summary line when the engine stops (decision 0060).
    bool flow_order = false;
    // --test-churn-every S: every S seconds control removes the last
    // configured peer, or adds it back (Feature 5 §6.3).
    u32 churn_every_s = 0;
    u32 churn_count = 0; // --test-churn-count N: stop after N (0: never)
    // --test-send-hello S: every S seconds a Feature 6 §5 hello to each peer (C6).
    u32 hello_every_s = 0;
    // --test-fixed-path E: every peer's E is E, settled (Feature 6 M2 gate).
    u32 fixed_path = 0;
    // --test-pmtu-raise S: §6's raise interval is S seconds (Feature 6 M4).
    u32 pmtu_raise_s = 0;
    // --test-path-change-on-hup: SIGHUP raises Feature 3 PathChanged for every peer.
    bool path_change_on_hup = false;
};

struct SplitArgs {
    HookOptions hooks;
    std::vector<char*> engine_argv; // argv[0] and every non-hook argument, in order
};

// Throws std::runtime_error on a hook option without its value.
SplitArgs split_args(std::span<char* const> argv);

// Arms the fault points of the fault-point build (faults.cpp). Call before
// engine::run starts any thread. False: no memory for the nonce log.
bool arm_faults(HookOptions const& hooks) noexcept;

// After engine::run returns: the nonce log to its file, and one summary line.
// False if it could not be written or did not hold every block.
bool write_nonce_log(HookOptions const& hooks) noexcept;

// The flow-order check (flow_order.cpp): arm before engine::run; report after.
void arm_flow_order(HookOptions const& hooks) noexcept;
void report_flow_order() noexcept;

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
