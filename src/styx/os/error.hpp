#pragma once

// The error every styx::os call returns: the system call that failed and
// its errno. Callers decide what a failure means; this layer never logs.

namespace styx::os {

struct Error {
    char const* call; // the failing system call, e.g. "signalfd"
    int code;         // errno
};

// The errno description ("No such file or directory"). Never allocates.
[[nodiscard]] char const* describe(Error const& e) noexcept;

} // namespace styx::os
