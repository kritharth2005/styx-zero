// Compiled with NDEBUG forced on (see tests/CMakeLists.txt), so this checks
// that STYX_ASSERT does not follow <cassert>'s convention in any build type.
#ifndef NDEBUG
#error "this translation unit must be compiled with NDEBUG"
#endif

#include "assert_ndebug.hpp"
#include "styx/core/assert.hpp"

namespace {
// Mutable and volatile on purpose: keeps the check out of constant folding.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
bool volatile always_false = false;
} // namespace

void styx::test::assert_false_with_ndebug()
{
    STYX_ASSERT(always_false);
}
