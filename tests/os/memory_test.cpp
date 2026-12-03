#include "styx/os/memory.hpp"

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <ios>
#include <span>
#include <sstream>
#include <string>
#include <utility>

namespace styx::os {
namespace {

// The smaps entry of the mapping that starts at `addr`: its "Rss:" in kB and
// its "VmFlags:" line.
struct Smaps {
    bool found = false;
    long rss_kb = -1;
    std::string vm_flags;
};

Smaps smaps_of(void const* addr)
{
    std::ifstream f("/proc/self/smaps");
    std::ostringstream want;
    // NOLINTNEXTLINE(*-reinterpret-cast): printing an address, not dereferencing it
    want << std::hex << reinterpret_cast<std::uintptr_t>(addr) << '-';
    Smaps s;
    bool in = false;
    for (std::string line; std::getline(f, line);) {
        bool const header = !line.empty() && line.find(':') > line.find(' ');
        if (header) {
            if (in) {
                break;
            }
            in = line.starts_with(want.str());
            s.found = s.found || in;
            continue;
        }
        if (!in) {
            continue;
        }
        if (line.starts_with("Rss:")) {
            s.rss_kb = std::stol(line.substr(4));
        } else if (line.starts_with("VmFlags:")) {
            s.vm_flags = line.substr(8) + " ";
        }
    }
    return s;
}

bool thp_possible()
{
    std::ifstream f("/sys/kernel/mm/transparent_hugepage/enabled");
    std::string line;
    std::getline(f, line);
    return !line.empty() && line.find("[never]") == std::string::npos;
}

TEST(PacketMemoryTest, RoundsToHugePagesAndAligns)
{
    auto m = PacketMemory::map((usize{3} * 1024 * 1024) + 1);
    ASSERT_TRUE(m.has_value()) << describe(m.error());
    EXPECT_EQ(m->size(), usize{4} * 1024 * 1024);
    // NOLINTNEXTLINE(*-reinterpret-cast): checking alignment, not dereferencing
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(m->data()) % PacketMemory::alignment, 0U);
}

TEST(PacketMemoryTest, IsPopulatedWritableAndExcludedFromCoreDumps)
{
    auto m = PacketMemory::map(usize{4} * 1024 * 1024);
    ASSERT_TRUE(m.has_value()) << describe(m.error());
    Smaps const before = smaps_of(m->data());
    ASSERT_TRUE(before.found);
    // Populated at map time: every page is resident before the first write.
    EXPECT_EQ(before.rss_kb, 4 * 1024);
    EXPECT_NE(before.vm_flags.find(" dd "), std::string::npos) << before.vm_flags;
    if (thp_possible()) {
        EXPECT_NE(before.vm_flags.find(" hg "), std::string::npos) << before.vm_flags;
    }
    std::span<u8> const bytes(m->data(), m->size());
    std::memset(bytes.data(), 0xA5, bytes.size());
    EXPECT_EQ(bytes.back(), 0xA5);
}

TEST(PacketMemoryTest, UnmapsOnDestructionAndMoves)
{
    void const* addr = nullptr;
    {
        auto m = PacketMemory::map(PacketMemory::alignment);
        ASSERT_TRUE(m.has_value());
        addr = m->data();
        PacketMemory const moved(std::move(*m));
        EXPECT_EQ(moved.data(), addr);
        // NOLINTNEXTLINE(bugprone-use-after-move): checking the moved-from state
        EXPECT_EQ(m->data(), nullptr);
        EXPECT_TRUE(smaps_of(addr).found);
    }
    EXPECT_FALSE(smaps_of(addr).found);
}

} // namespace
} // namespace styx::os
