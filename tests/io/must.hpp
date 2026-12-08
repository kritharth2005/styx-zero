#pragma once

// Test helper: the value of an optional the test cannot go on without.
// An empty one fails the test by throwing, which GoogleTest reports.

#include <optional>
#include <stdexcept>
#include <utility>

namespace styx::io::test {

template <typename T>
T must(std::optional<T> o, char const* what = "expected a value")
{
    if (!o) {
        throw std::logic_error(what);
    }
    return std::move(*o);
}

} // namespace styx::io::test
