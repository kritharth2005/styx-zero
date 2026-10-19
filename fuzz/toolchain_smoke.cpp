// Toolchain check only: exercises the libFuzzer + ASan + UBSan link and run
// path. Not a protocol fuzz target.
#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    std::span<std::uint8_t const> const input{data, size};
    styx::u64 sum = 0;
    for (std::uint8_t const byte : input) {
        sum += byte;
    }
    STYX_ASSERT(sum <= static_cast<styx::u64>(input.size()) * 255U);
    return 0;
}
