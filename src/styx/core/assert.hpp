#pragma once

// STYX_ASSERT(cond): abort the process if `cond` is false.
//
// Enabled in every build type and independent of NDEBUG (docs/ENGINEERING.md,
// invariant 8). The condition is evaluated exactly once.
//
// Cost when the condition holds: one compare and one branch the compiler
// lays out as not-taken ([[unlikely]]). The failure path is an out-of-line
// [[gnu::cold]] call, so it adds no instruction bytes to the hot path beyond
// the call site and lands in .text.unlikely.
//
// The message contains only the expression text and source location, never
// runtime values, so it cannot leak packet contents or keys.

namespace styx::core::detail {

[[noreturn, gnu::cold, gnu::noinline]] void assert_fail(char const* expr, char const* file,
                                                        int line, char const* func) noexcept;

} // namespace styx::core::detail

// A macro, not a function: it must stringize `cond` and capture the call
// site's __FILE__ and __LINE__.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define STYX_ASSERT(cond)                                                                          \
    do {                                                                                           \
        if (!(cond)) [[unlikely]]                                                                  \
            ::styx::core::detail::assert_fail(#cond, __FILE__, __LINE__, __func__);                \
    } while (false)
