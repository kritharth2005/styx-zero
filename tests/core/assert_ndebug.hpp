#pragma once

// Shared between assert_test.cpp and assert_ndebug_test.cpp. The second is
// compiled with NDEBUG forced on (see tests/CMakeLists.txt), so the function
// must live in its own translation unit.

namespace styx::test {

void assert_false_with_ndebug();

} // namespace styx::test
