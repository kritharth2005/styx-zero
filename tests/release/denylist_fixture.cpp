// A binary that contains every hook-denylist.txt entry, so the release
// audit can show its scan finds each one (a positive control). Test code
// only; never linked into anything.

#include <array>
#include <cstdio>

namespace styx::testhooks {
namespace {

// One function with a hook-like symbol name, so the nm scan has a symbol
// (not only bytes) to find.
[[gnu::noinline]] int EphemeralRandom_fix_next_ephemeral_TestRandom_DeterministicRandom(int x)
{
    return x + 1;
}

} // namespace
} // namespace styx::testhooks

int main(int argc, char** /*argv*/)
{
    static constexpr std::array entries{
        "test-ephemeral",      "test_ephemeral", "fix_next_ephemeral", "STYX_NETNS_TEST_HOOKS",
        "TestRandom",          "testhooks",      "styx_test_hooks",    "EphemeralRandom",
        "DeterministicRandom", "styx_testing",   "fault_point",        "STYX_FAULT_POINTS",
        "arm_faults",          "test-fail-call", "test-wedge",         "null_aead",
        "test-null-aead",
    };
    // Print only when asked (never, in the test), so every entry is used.
    if (argc > 5) {
        for (char const* e : entries) {
            std::puts(e);
        }
    }
    return styx::testhooks::EphemeralRandom_fix_next_ephemeral_TestRandom_DeterministicRandom(
               argc) == 0
               ? 1
               : 0;
}
