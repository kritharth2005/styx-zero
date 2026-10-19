// Toolchain check only: exercises the libFuzzer + ASan + UBSan link and run
// path. Not a protocol fuzz target.
#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    styx::u64 sum = 0;
    for (std::size_t i = 0; i < size; ++i)
        sum += data[i];
    STYX_ASSERT(sum <= static_cast<styx::u64>(size) * 255u);
    return 0;
}
