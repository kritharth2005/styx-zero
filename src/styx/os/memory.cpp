#include "styx/os/memory.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/os/error.hpp"

#include <sys/mman.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <expected>

namespace styx::os {

namespace {

// Linux 5.14. Older kernels return EINVAL; map() then touches the pages.
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE                                                                        \
    23 // NOLINT(cppcoreguidelines-macro-usage): mirrors the kernel ABI value
#endif

// Faults every page in by writing it. Only used when MADV_POPULATE_WRITE is
// unknown to the kernel.
void touch_pages(u8* p, usize size) noexcept
{
    auto const page = static_cast<usize>(::sysconf(_SC_PAGESIZE));
    for (usize off = 0; off < size; off += page) {
        // volatile: the write must happen even though nothing reads it.
        *static_cast<u8 volatile*>(p + off) = 0;
    }
}

} // namespace

std::expected<PacketMemory, Error> PacketMemory::map(usize bytes) noexcept
{
    STYX_ASSERT(bytes > 0 && bytes <= SIZE_MAX - (2 * alignment));
    usize const size = (bytes + alignment - 1) / alignment * alignment;
    // Over-map by one alignment unit and trim, so the region starts on a
    // 2 MiB boundary and every 2 MiB of it can be one huge page. Untouched
    // anonymous memory costs nothing, and both trims are startup-only.
    usize const span = size + alignment;
    void* const raw =
        ::mmap(nullptr, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) { // NOLINT(performance-no-int-to-ptr): MAP_FAILED is the ABI's sentinel
        return std::unexpected(Error{.call = "mmap", .code = errno});
    }
    auto const base = reinterpret_cast<std::uintptr_t>(raw);
    std::uintptr_t const start = (base + alignment - 1) / alignment * alignment;
    usize const head = start - base;
    usize const tail = span - head - size;
    // NOLINTBEGIN(performance-no-int-to-ptr): addresses inside our own mapping
    auto* const data = reinterpret_cast<u8*>(start);
    if (head > 0) {
        STYX_ASSERT(::munmap(raw, head) == 0);
    }
    if (tail > 0) {
        STYX_ASSERT(::munmap(data + size, tail) == 0);
    }
    // NOLINTEND(performance-no-int-to-ptr)
    PacketMemory m(data, size);

    if (::madvise(data, size, MADV_HUGEPAGE) != 0 && errno != EINVAL) {
        return std::unexpected(Error{.call = "madvise(MADV_HUGEPAGE)", .code = errno});
    }
    if (::madvise(data, size, MADV_DONTDUMP) != 0) {
        return std::unexpected(Error{.call = "madvise(MADV_DONTDUMP)", .code = errno});
    }
    if (::madvise(data, size, MADV_POPULATE_WRITE) != 0) {
        if (errno != EINVAL) {
            return std::unexpected(Error{.call = "madvise(MADV_POPULATE_WRITE)", .code = errno});
        }
        touch_pages(data, size);
    }
    return m;
}

void PacketMemory::reset() noexcept
{
    if (data_ != nullptr) {
        // munmap fails only for an invalid range, which ours never is.
        STYX_ASSERT(::munmap(data_, size_) == 0);
        data_ = nullptr;
        size_ = 0;
    }
}

} // namespace styx::os
