// §4.3: the engine's own secrets live in mlocked, MADV_DONTDUMP memory, and
// the startup budget (keypair slab plus handshake secrets) is exactly what
// the engine locks and is what a too-low RLIMIT_MEMLOCK error names
// (decision 0015, "Engine secrets in locked memory").
#include "styx/session/memlock.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/locked_memory.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <sys/resource.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <fstream>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>

namespace styx::session {
namespace {

std::array<u8, 32> key_of(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    k[0] = 0x40;
    return k;
}

// The numeric address of `p` (not std::bit_cast; see locked_memory_test.cpp).
std::uintptr_t address_of(void const* p)
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    return reinterpret_cast<std::uintptr_t>(p);
}

// VmFlags of the mapping that contains the whole of `bytes`; empty if no
// single mapping does.
std::set<std::string> flags_of_mapping_containing(std::span<u8 const> bytes)
{
    std::uintptr_t const lo = address_of(bytes.data());
    std::uintptr_t const hi = lo + bytes.size();
    std::ifstream smaps("/proc/self/smaps");
    std::set<std::string> flags;
    bool in = false;
    for (std::string line; std::getline(smaps, line);) {
        auto const dash = line.find('-');
        bool const header = dash != std::string::npos && dash > 0 &&
                            line.find_first_not_of("0123456789abcdef") == dash;
        if (header) {
            auto const space = line.find(' ', dash);
            // 64-bit parse: on i386 a mapping can still be compared exactly.
            u64 const start = std::stoull(line.substr(0, dash), nullptr, 16);
            u64 const end = std::stoull(line.substr(dash + 1, space - dash - 1), nullptr, 16);
            in = start <= lo && hi <= end;
            continue;
        }
        if (in && line.starts_with("VmFlags:")) {
            std::istringstream f(line.substr(8));
            for (std::string flag; f >> flag;) {
                flags.insert(flag);
            }
            return flags;
        }
    }
    return flags;
}

// VmLck of this process in bytes.
usize locked_now()
{
    std::ifstream status("/proc/self/status");
    for (std::string line; std::getline(status, line);) {
        if (line.starts_with("VmLck:")) {
            return std::stoul(line.substr(6)) * 1024;
        }
    }
    ADD_FAILURE() << "no VmLck in /proc/self/status";
    return 0;
}

constexpr std::array<u8, 32> psk{1, 2, 3};

TEST(MemlockTest, EngineSecretsAreLockedAndNotDumped)
{
    RcuThread const rcu;
    SystemRandom rng;
    test::TestTables tables(4);
    auto engine = HandshakeEngine::create(StaticIdentity::from_private(key_of(1)), {}, rng,
                                          tables.table, *tables.sessions);
    ASSERT_TRUE(engine.has_value());
    crypto::SecretKey32 const remote_private{key_of(2)};
    PeerId const peer = engine->add_peer(crypto::x25519_public_key(remote_private), psk).value();
    // A pending initiation, so its ephemeral is live.
    ASSERT_TRUE(engine
                    ->create_initiation(peer, MonoTime{ns_per_s},
                                        WallTime{.unix_seconds = 1'800'000'000, .nanoseconds = 0})
                    .has_value());

    auto const loc = engine->secret_locations(peer);
    struct Named {
        std::string_view name;
        std::span<u8 const> bytes;
    };
    for (auto const& [name, bytes] : std::array<Named, 8>{{
             {.name = "static private key", .bytes = loc.static_private},
             {.name = "cookie secret", .bytes = loc.cookie_secret},
             {.name = "psk", .bytes = loc.psk},
             {.name = "static-static DH", .bytes = loc.static_static},
             {.name = "pending ephemeral", .bytes = loc.pending_ephemeral},
             {.name = "stored cookie", .bytes = loc.stored_cookie},
             {.name = "responder ephemeral (working state)", .bytes = loc.responder_ephemeral},
             {.name = "session keys (working state)", .bytes = loc.session_keys},
         }}) {
        auto const flags = flags_of_mapping_containing(bytes);
        EXPECT_TRUE(flags.contains("lo")) << name << ": VM_LOCKED";
        EXPECT_TRUE(flags.contains("dd")) << name << ": VM_DONTDUMP";
    }
    // Moving the engine moves the mappings, not the secrets.
    HandshakeEngine const moved = std::move(*engine);
    EXPECT_EQ(moved.secret_locations(peer).static_private.data(), loc.static_private.data());
}

// The budget is exactly what the session table and the engine lock.
TEST(MemlockTest, BudgetIsWhatTheEngineLocks)
{
    constexpr usize peers = 300;
    RcuThread const rcu;
    SystemRandom rng;
    test::TestIndices idx(SessionTable::indices_needed(peers));
    auto const budget = memlock_budget(peers);
    usize const before = locked_now();
    auto sessions = SessionTable::create({.max_peers = peers}, idx.table);
    ASSERT_TRUE(sessions.has_value());
    EXPECT_EQ(locked_now() - before, budget.keypair_slab);
    auto engine = HandshakeEngine::create(StaticIdentity::from_private(key_of(1)), {}, rng,
                                          idx.table, **sessions);
    ASSERT_TRUE(engine.has_value());
    EXPECT_EQ(locked_now() - before, budget.total());
    EXPECT_EQ(budget.handshake_secrets, HandshakeEngine::locked_bytes(peers));
    EXPECT_GT(budget.handshake_secrets, 0U);
}

// Run in a child: the limit leaves room for the keypair slab but not for the
// handshake secrets. The session table is created; the engine is not, and
// its message names the whole budget, not just the region that failed.
void say(std::string_view text)
{
    ssize_t const written = write(STDERR_FILENO, text.data(), text.size());
    (void)written; // best effort: the exit code carries the result
}

void low_limit_child()
{
    if (geteuid() == 0) { // root has CAP_IPC_LOCK, which ignores the limit
        if (setgid(65534) != 0 || setuid(65534) != 0) {
            say("could not drop root\n");
            std::_Exit(3);
        }
    }
    constexpr usize peers = 64;
    RcuThread const rcu;
    SystemRandom rng;
    test::TestIndices idx(SessionTable::indices_needed(peers));
    auto const budget = memlock_budget(peers);
    rlimit lim{};
    if (getrlimit(RLIMIT_MEMLOCK, &lim) != 0) {
        std::_Exit(4);
    }
    lim.rlim_cur = locked_now() + budget.keypair_slab;
    if (setrlimit(RLIMIT_MEMLOCK, &lim) != 0) {
        std::_Exit(4);
    }
    auto sessions = SessionTable::create({.max_peers = peers}, idx.table);
    if (!sessions) {
        say("the keypair slab should fit\n");
        std::_Exit(5);
    }
    auto const engine = HandshakeEngine::create(StaticIdentity::from_private(key_of(1)), {}, rng,
                                                idx.table, **sessions);
    if (engine.has_value()) {
        std::_Exit(6); // must never succeed (and never fall back to unlocked memory)
    }
    std::array<char, 1024> msg{};
    std::string_view const text(msg.data(), engine.error().describe(msg));
    say(text);
    say("\n");
    bool const ok =
        engine.error().cause.step == crypto::LockedMemoryError::Step::mlock &&
        text.contains(std::format("for {} peers the engine locks {} bytes at startup", peers,
                                  budget.total())) &&
        text.contains(std::format("keypair slab {}, handshake secrets {}", budget.keypair_slab,
                                  budget.handshake_secrets)) &&
        text.contains(std::format("raise RLIMIT_MEMLOCK to at least {} bytes", budget.total())) &&
        text.contains("CAP_IPC_LOCK");
    std::_Exit(ok ? 0 : 7);
}

TEST(MemlockTest, TooLowLimitNamesTheWholeStartupBudget)
{
    EXPECT_EXIT(low_limit_child(), testing::ExitedWithCode(0), "the engine locks");
}

} // namespace
} // namespace styx::session
