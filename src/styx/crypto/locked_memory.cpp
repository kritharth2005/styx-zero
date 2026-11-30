#include "styx/crypto/locked_memory.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <expected>
#include <format>
#include <limits>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>

namespace styx::crypto {
namespace {

u64 memlock_limit() noexcept
{
    rlimit lim{};
    if (getrlimit(RLIMIT_MEMLOCK, &lim) != 0 || lim.rlim_cur == RLIM_INFINITY) {
        return std::numeric_limits<u64>::max();
    }
    return lim.rlim_cur;
}

// VmLck from /proc/self/status, in bytes; 0 if it cannot be read. Only used
// to make a failure message more useful, never for a decision.
u64 already_locked() noexcept
{
    // open(2) is declared variadic (for its optional mode); none is passed.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
    int const fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    std::array<char, 4096> buf{};
    ssize_t const n = read(fd, buf.data(), buf.size());
    (void)close(fd);
    if (n <= 0) {
        return 0;
    }
    std::string_view const text(buf.data(), static_cast<usize>(n));
    constexpr std::string_view key = "VmLck:";
    auto pos = text.find(key);
    if (pos == std::string_view::npos) {
        return 0;
    }
    pos = text.find_first_not_of(" \t", pos + key.size());
    if (pos == std::string_view::npos) {
        return 0;
    }
    u64 kb = 0;
    auto const [ptr, ec] = std::from_chars(text.data() + pos, text.data() + text.size(), kb);
    (void)ptr;
    return ec == std::errc{} ? kb * 1024 : 0;
}

std::string_view errno_name(int e) noexcept
{
    switch (e) {
    case ENOMEM:
        return "ENOMEM";
    case EAGAIN:
        return "EAGAIN";
    case EPERM:
        return "EPERM";
    case EINVAL:
        return "EINVAL";
    default:
        return "errno";
    }
}

std::string_view step_name(LockedMemoryError::Step s) noexcept
{
    switch (s) {
    case LockedMemoryError::Step::mmap:
        return "mmap";
    case LockedMemoryError::Step::madvise_dontdump:
        return "madvise(MADV_DONTDUMP)";
    case LockedMemoryError::Step::mlock:
        return "mlock";
    }
    return "?";
}

} // namespace

namespace {

// format_to_n writes into the caller's buffer: no allocation, and the format
// string is checked at compile time, so nothing here can throw.
usize describe_into(LockedMemoryError const& e, std::span<char> out,
                    std::string_view advice) noexcept
{
    if (out.empty()) {
        return 0;
    }
    auto const max = static_cast<std::ptrdiff_t>(out.size() - 1);
    auto const r =
        e.memlock_limit == std::numeric_limits<u64>::max()
            ? std::format_to_n(out.data(), max,
                               "{} of {} bytes failed ({} {}): RLIMIT_MEMLOCK is unlimited, {} "
                               "already locked{}",
                               step_name(e.step), e.requested_bytes, errno_name(e.error), e.error,
                               e.already_locked, advice)
            : std::format_to_n(out.data(), max,
                               "{} of {} bytes failed ({} {}): RLIMIT_MEMLOCK is {} bytes, {} "
                               "already locked{}",
                               step_name(e.step), e.requested_bytes, errno_name(e.error), e.error,
                               e.memlock_limit, e.already_locked, advice);
    auto const n = std::min(static_cast<usize>(r.size), out.size() - 1);
    out[n] = '\0';
    return n;
}

} // namespace

usize LockedMemoryError::describe(std::span<char> out) const noexcept
{
    return describe_into(*this, out, "; raise the limit or grant CAP_IPC_LOCK");
}

usize LockedMemoryError::describe_cause(std::span<char> out) const noexcept
{
    return describe_into(*this, out, "");
}

usize LockedRegion::rounded_size(usize bytes) noexcept
{
    auto const page = static_cast<usize>(sysconf(_SC_PAGESIZE));
    return (bytes + page - 1) / page * page;
}

std::expected<LockedRegion, LockedMemoryError> LockedRegion::create(usize bytes) noexcept
{
    STYX_ASSERT(bytes > 0);
    usize const size = rounded_size(bytes);

    auto fail = [size](LockedMemoryError::Step step, int err) {
        return std::unexpected(LockedMemoryError{.step = step,
                                                 .error = err,
                                                 .requested_bytes = size,
                                                 .memlock_limit = memlock_limit(),
                                                 .already_locked = already_locked()});
    };

    void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        return fail(LockedMemoryError::Step::mmap, errno);
    }
    // Excluded from dumps before any secret can be written to it.
    if (madvise(p, size, MADV_DONTDUMP) != 0) {
        int const e = errno;
        (void)munmap(p, size);
        return fail(LockedMemoryError::Step::madvise_dontdump, e);
    }
    // The raw system call, not libc's mlock(): the sanitizer runtimes
    // intercept mlock() and turn it into a no-op that returns 0 (found on
    // 2026-11-29 with GCC 13 ASan: VM_LOCKED was missing), which would be a
    // silent fallback to unlocked memory in sanitizer builds. The kernel's
    // answer is the same in every build.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): syscall(2) is variadic by definition
    if (syscall(SYS_mlock, p, size) != 0) {
        int const e = errno;
        (void)munmap(p, size);
        return fail(LockedMemoryError::Step::mlock, e);
    }
    return LockedRegion(static_cast<u8*>(p), size);
}

void LockedRegion::reset() noexcept
{
    if (base_ == nullptr) {
        return;
    }
    zeroize(std::span{base_, size_});
    (void)munlock(base_, size_);
    (void)munmap(base_, size_);
    base_ = nullptr;
    size_ = 0;
}

LockedRegion::~LockedRegion()
{
    reset();
}

LockedRegion::LockedRegion(LockedRegion&& other) noexcept
    : base_(std::exchange(other.base_, nullptr))
    , size_(std::exchange(other.size_, 0))
{
}

LockedRegion& LockedRegion::operator=(LockedRegion&& other) noexcept
{
    if (this != &other) {
        reset();
        base_ = std::exchange(other.base_, nullptr);
        size_ = std::exchange(other.size_, 0);
    }
    return *this;
}

} // namespace styx::crypto
