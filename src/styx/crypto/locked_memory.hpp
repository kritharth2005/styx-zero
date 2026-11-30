#pragma once

// Memory for secrets (feature 1 §4.3): anonymous pages that are mlocked (never
// swapped) and marked MADV_DONTDUMP (never in a core dump), sized once at
// startup. If any step fails, creation fails and says why, with the numbers
// needed to fix it. It never falls back to unlocked memory (owner decision,
// 2026-11-29; decision 0015).
//
// The region is zeroized with a non-elidable zeroize before it is unmapped
// (invariant 6).

#include "styx/core/types.hpp"

#include <expected>
#include <span>

namespace styx::crypto {

struct LockedMemoryError {
    enum class Step : u8 { mmap, madvise_dontdump, mlock };

    Step step = Step::mmap;
    int error = 0;             // errno of the failing call
    usize requested_bytes = 0; // page-rounded size asked for
    u64 memlock_limit = 0;     // soft RLIMIT_MEMLOCK in bytes; UINT64_MAX if unlimited
    u64 already_locked = 0;    // VmLck of this process in bytes, 0 if unknown

    // A one-line description for the startup log, for example "mlock of
    // 1048576 bytes failed (ENOMEM 12): RLIMIT_MEMLOCK is 65536 bytes, 0 already
    // locked; raise the limit or grant CAP_IPC_LOCK". Writes at most
    // out.size() - 1 characters plus a NUL; returns the length written.
    [[nodiscard]] usize describe(std::span<char> out) const noexcept;

    // The same without the advice at the end, for a caller that gives its
    // own (session::MemlockError names the engine's whole startup budget).
    [[nodiscard]] usize describe_cause(std::span<char> out) const noexcept;
};

class LockedRegion {
public:
    // `bytes` is rounded up to whole pages and must be > 0.
    [[nodiscard]] static std::expected<LockedRegion, LockedMemoryError>
    create(usize bytes) noexcept;

    // The size create(bytes) maps and locks: `bytes` rounded up to pages.
    [[nodiscard]] static usize rounded_size(usize bytes) noexcept;

    LockedRegion() = default;
    ~LockedRegion();
    LockedRegion(LockedRegion const&) = delete;
    LockedRegion& operator=(LockedRegion const&) = delete;
    LockedRegion(LockedRegion&& other) noexcept;
    LockedRegion& operator=(LockedRegion&& other) noexcept;

    [[nodiscard]] std::span<u8> bytes() const noexcept { return {base_, size_}; }

private:
    LockedRegion(u8* base, usize size) noexcept
        : base_(base)
        , size_(size)
    {
    }
    void reset() noexcept;

    u8* base_ = nullptr;
    usize size_ = 0;
};

} // namespace styx::crypto
