#pragma once

// Reading a small local file whole, with the owner and mode of the file
// that was actually read (fstat on the open descriptor, so a rename between
// a check and the read cannot swap the file). For the interim config file
// (feature 2 §9.1), which holds private keys: the caller zeroizes the bytes
// when it is done with them.

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"

#include <sys/types.h>

#include <expected>
#include <vector>

namespace styx::os {

struct FileContents {
    // The whole read buffer (never shrunk, so zeroizing all of it reaches
    // every byte that held file contents); the file is its first `size`.
    std::vector<char> buffer;
    usize size = 0;
    uid_t owner = 0;
    mode_t mode = 0; // permission bits only
};

// Fails with {"read", EFBIG} for a file larger than `max_bytes`, and with
// {"open", ...} for one that is not a regular file.
[[nodiscard]] std::expected<FileContents, Error> read_file(char const* path,
                                                           usize max_bytes) noexcept;

} // namespace styx::os
