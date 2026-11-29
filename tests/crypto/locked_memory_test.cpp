// §4.3: secrets live in memory that is mlocked and excluded from core dumps;
// when it cannot be locked, creation fails loudly, never unlocked.
#include "styx/crypto/locked_memory.hpp"

#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <sys/resource.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>

namespace styx::crypto {
namespace {

// The numeric address of `p`. Not std::bit_cast: clang-tidy 19's static
// analyzer crashes evaluating a bit_cast of a pointer in a test body
// (2026-11-29, "Error evaluating statement").
std::uintptr_t address_of(void const* p)
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    return reinterpret_cast<std::uintptr_t>(p);
}

// The smaps entry for the mapping that starts at `addr`.
struct Mapping {
    bool found = false;
    usize locked_kb = 0;
    std::set<std::string> flags;
};

Mapping mapping_at(void const* addr)
{
    std::ifstream smaps("/proc/self/smaps");
    std::string const start = std::format("{:x}-", address_of(addr));
    Mapping m;
    bool in = false;
    for (std::string line; std::getline(smaps, line);) {
        // A mapping's header line is "start-end perms ...": a hex start, then '-'.
        auto const dash = line.find('-');
        bool const header = dash != std::string::npos && dash > 0 &&
                            line.find_first_not_of("0123456789abcdef") == dash;
        if (header) {
            in = line.starts_with(start);
            m.found = m.found || in;
            continue;
        }
        if (!in) {
            continue;
        }
        if (line.starts_with("Locked:")) {
            m.locked_kb = std::stoul(line.substr(7));
        }
        if (line.starts_with("VmFlags:")) {
            std::istringstream f(line.substr(8));
            for (std::string flag; f >> flag;) {
                m.flags.insert(flag);
            }
        }
    }
    return m;
}

TEST(LockedMemoryTest, RegionIsLockedAndNotDumped)
{
    constexpr usize size = (3 * 4096) + 100; // rounded up to whole pages
    auto r = LockedRegion::create(size);
    ASSERT_TRUE(r.has_value());
    EXPECT_GE(r->bytes().size(), size);
    EXPECT_EQ(address_of(r->bytes().data()) % 4096, 0U);
    EXPECT_TRUE(std::ranges::all_of(r->bytes(), [](u8 b) { return b == 0; }));

    auto const m = mapping_at(r->bytes().data());
    ASSERT_TRUE(m.found);
    EXPECT_TRUE(m.flags.contains("lo")) << "VM_LOCKED";
    EXPECT_TRUE(m.flags.contains("dd")) << "VM_DONTDUMP";
    EXPECT_GE(m.locked_kb * 1024, size);
}

TEST(LockedMemoryTest, MoveTransfersOwnership)
{
    auto r = LockedRegion::create(4096);
    ASSERT_TRUE(r.has_value());
    auto const* p = r->bytes().data();
    LockedRegion const moved = std::move(*r);
    EXPECT_EQ(moved.bytes().data(), p);
    EXPECT_TRUE(r->bytes().empty()); // NOLINT(bugprone-use-after-move): checks the moved-from state
}

// Run in a child: without CAP_IPC_LOCK and with a soft RLIMIT_MEMLOCK below the
// request, creation fails with a message naming the request and the limit,
// and nothing unlocked is handed out.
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
    constexpr usize limit = usize{64} * 1024;
    constexpr usize request = usize{1024} * 1024;
    rlimit lim{};
    if (getrlimit(RLIMIT_MEMLOCK, &lim) != 0) {
        std::_Exit(4);
    }
    lim.rlim_cur = limit;
    if (setrlimit(RLIMIT_MEMLOCK, &lim) != 0) {
        std::_Exit(4);
    }
    auto const r = LockedRegion::create(request);
    if (r.has_value()) {
        std::_Exit(5); // must never succeed (and never fall back to unlocked memory)
    }
    std::array<char, 512> msg{};
    usize const n = r.error().describe(msg);
    std::string_view const text(msg.data(), n);
    say(text);
    say("\n");
    bool const names_request = text.contains("1048576 bytes");
    bool const names_limit = text.contains("RLIMIT_MEMLOCK is 65536 bytes");
    bool const right_step = r.error().step == LockedMemoryError::Step::mlock;
    std::_Exit(names_request && names_limit && right_step ? 0 : 6);
}

TEST(LockedMemoryTest, TooLowMemlockLimitFailsLoudly)
{
    EXPECT_EXIT(low_limit_child(), testing::ExitedWithCode(0), "mlock of 1048576 bytes failed");
}

} // namespace
} // namespace styx::crypto
