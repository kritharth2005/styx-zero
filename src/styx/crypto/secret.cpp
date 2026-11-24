#include "styx/crypto/secret.hpp"

// Upstream's lib_memzero0.h has no extern "C" guard (decision 0001).
extern "C" {
#include <lib_memzero0.h>
}

#include <cstddef>
#include <span>

namespace styx::crypto {

void zeroize(std::span<std::byte> bytes) noexcept
{
    if (!bytes.empty()) {
        Lib_Memzero0_memzero0(bytes.data(), bytes.size());
    }
}

} // namespace styx::crypto
