// Tests for STYX_ASSERT (CLAUDE.md invariant 8): it must abort on failure in
// every build type, including Release where CMake defines NDEBUG.
#include "styx/core/assert.hpp"

#include <gtest/gtest.h>

#include <csignal>

// Defined in assert_ndebug_test.cpp, which is compiled with NDEBUG.
void assert_false_with_ndebug();

namespace {

class AssertTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        // "threadsafe" re-executes the test binary instead of forking a
        // process that may hold sanitizer or allocator locks.
        GTEST_FLAG_SET(death_test_style, "threadsafe");
    }
};

TEST_F(AssertTest, PassingConditionContinues)
{
    int const x = 2;
    STYX_ASSERT(x == 2);
    SUCCEED();
}

TEST_F(AssertTest, FailingConditionAbortsWithExpressionAndLocation)
{
    int const x = 1;
    EXPECT_EXIT(STYX_ASSERT(x == 2), ::testing::KilledBySignal(SIGABRT),
                "STYX_ASSERT failed: x == 2 .*assert_test\\.cpp:[0-9]+");
}

TEST_F(AssertTest, EvaluatesConditionExactlyOnce)
{
    int calls = 0;
    STYX_ASSERT(++calls == 1);
    EXPECT_EQ(calls, 1);
}

TEST_F(AssertTest, UsableAsSingleStatementInUnbracedIfElse)
{
    bool const flag = false;
    int taken = 0;
    // Deliberately unbraced: this is the case the do/while(false) wrapper exists for.
    // NOLINTBEGIN(readability-braces-around-statements)
    if (flag)
        STYX_ASSERT(false);
    else
        taken = 1;
    // NOLINTEND(readability-braces-around-statements)
    EXPECT_EQ(taken, 1);
}

TEST_F(AssertTest, StillAbortsWhenNdebugIsDefined)
{
    EXPECT_EXIT(assert_false_with_ndebug(), ::testing::KilledBySignal(SIGABRT),
                "STYX_ASSERT failed");
}

} // namespace
