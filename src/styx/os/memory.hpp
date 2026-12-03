#pragma once

// Memory for packet buffers (feature 2 §5.1): anonymous, private, aligned to
// and sized in 2 MiB huge pages, marked MADV_HUGEPAGE and MADV_DONTDUMP
// (buffers hold users' plaintext, which must never reach a core dump), and
// fully populated before map() returns.
//
// Populating happens after the madvise calls, through MADV_POPULATE_WRITE,
// so the pages are faulted in as huge pages; MAP_POPULATE would fault them
// as 4 KiB pages before MADV_HUGEPAGE could apply (decision 0020). The
// calling thread does the faulting, so call map() on the thread that will
// use the memory: its NUMA node gets the pages (first touch).

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"

#include <expected>
#include <utility>

namespace styx::os {

class PacketMemory {
public:
    static constexpr usize alignment = usize{2} * 1024 * 1024;

    // Maps at least `bytes` (rounded up to `alignment`). Fails if any step
    // other than MADV_HUGEPAGE fails; MADV_HUGEPAGE is best effort (EINVAL
    // when the kernel has no transparent huge pages).
    [[nodiscard]] static std::expected<PacketMemory, Error> map(usize bytes) noexcept;

    PacketMemory() noexcept = default;
    ~PacketMemory() { reset(); }
    PacketMemory(PacketMemory const&) = delete;
    PacketMemory& operator=(PacketMemory const&) = delete;
    PacketMemory(PacketMemory&& other) noexcept
        : data_(std::exchange(other.data_, nullptr))
        , size_(std::exchange(other.size_, 0))
    {
    }
    PacketMemory& operator=(PacketMemory&& other) noexcept
    {
        if (this != &other) {
            reset();
            data_ = std::exchange(other.data_, nullptr);
            size_ = std::exchange(other.size_, 0);
        }
        return *this;
    }

    [[nodiscard]] u8* data() const noexcept { return data_; }
    [[nodiscard]] usize size() const noexcept { return size_; }

private:
    PacketMemory(u8* data, usize size) noexcept
        : data_(data)
        , size_(size)
    {
    }
    void reset() noexcept;

    u8* data_ = nullptr;
    usize size_ = 0;
};

} // namespace styx::os
