// alloc-guard: an LD_PRELOAD library, for tests only (feature 2 §13), that
// counts heap allocations per thread name once the engine has logged
// "styx-engine: ready", and writes them at exit to the file named by
// $STYX_ALLOC_GUARD_OUT, one line per thread name:
//
//   thread=styx-w0 allocations=0
//
// Interposed: malloc, calloc, realloc, aligned_alloc, posix_memalign,
// memalign, valloc and pvalloc. operator new and new[] reach malloc in
// libstdc++ and libc++, so they are counted through it. The guard arms when
// a write(2) to stderr carries the engine's ready line; the engine logs
// with one write(2) per line.
//
// Never linked into any engine binary; loaded only by the netns tests.

#include <dlfcn.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <sys/prctl.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>

namespace {

using MallocFn = void* (*)(std::size_t);
using CallocFn = void* (*)(std::size_t, std::size_t);
using ReallocFn = void* (*)(void*, std::size_t);
using AlignedAllocFn = void* (*)(std::size_t, std::size_t);
using PosixMemalignFn = int (*)(void**, std::size_t, std::size_t);
using WriteFn = ssize_t (*)(int, void const*, std::size_t);

// NOLINTBEGIN(cppcoreguidelines-avoid-non-const-global-variables): the
// interposer's state is process-global by nature.
std::atomic<bool> g_armed{false};

// Counts per thread name: a small open table, no allocation.
constexpr std::size_t slots = 64;
struct Slot {
    std::atomic<bool> used{false};
    std::array<char, 16> name{};
    std::atomic<unsigned long> count{0};
};
std::array<Slot, slots> g_table{};
std::atomic<bool> g_table_lock{false};

// dlsym may itself call calloc: serve those from a static arena.
alignas(16) std::array<unsigned char, 8192> g_arena{};
std::atomic<std::size_t> g_arena_used{0};
thread_local bool t_resolving = false;
// NOLINTEND(cppcoreguidelines-avoid-non-const-global-variables)

bool in_arena(void const* p)
{
    auto const* b = static_cast<unsigned char const*>(p);
    return b >= g_arena.data() && b < g_arena.data() + g_arena.size();
}

void* arena_alloc(std::size_t n)
{
    std::size_t const size = (n + 15) & ~std::size_t{15};
    std::size_t const at = g_arena_used.fetch_add(size);
    if (at + size > g_arena.size()) {
        std::abort();
    }
    return &g_arena.at(at);
}

template <typename Fn>
Fn next(char const* name)
{
    void* const f = dlsym(RTLD_NEXT, name);
    if (f == nullptr) {
        std::abort();
    }
    return reinterpret_cast<Fn>(f); // NOLINT(*-reinterpret-cast): dlsym's contract
}

// The real functions, resolved once (before main, or on first use). While
// dlsym runs, allocations come from the arena. No function-local statics:
// their guards could recurse into malloc.
// NOLINTBEGIN(cppcoreguidelines-avoid-non-const-global-variables)
MallocFn g_malloc = nullptr;
CallocFn g_calloc = nullptr;
ReallocFn g_realloc = nullptr;
void (*g_free)(void*) = nullptr;
AlignedAllocFn g_aligned_alloc = nullptr;
AlignedAllocFn g_memalign = nullptr;
PosixMemalignFn g_posix_memalign = nullptr;
MallocFn g_valloc = nullptr;
MallocFn g_pvalloc = nullptr;
WriteFn g_write = nullptr;
// NOLINTEND(cppcoreguidelines-avoid-non-const-global-variables)

void resolve()
{
    if (g_write != nullptr) {
        return;
    }
    t_resolving = true;
    g_malloc = next<MallocFn>("malloc");
    g_calloc = next<CallocFn>("calloc");
    g_realloc = next<ReallocFn>("realloc");
    g_free = next<void (*)(void*)>("free");
    g_aligned_alloc = next<AlignedAllocFn>("aligned_alloc");
    g_memalign = next<AlignedAllocFn>("memalign");
    g_posix_memalign = next<PosixMemalignFn>("posix_memalign");
    g_valloc = next<MallocFn>("valloc");
    g_pvalloc = next<MallocFn>("pvalloc");
    g_write = next<WriteFn>("write");
    t_resolving = false;
}

[[gnu::constructor]] void resolve_at_load()
{
    resolve();
}

void count()
{
    if (!g_armed.load(std::memory_order_relaxed) || t_resolving) {
        return;
    }
    std::array<char, 16> name{};
    if (prctl(PR_GET_NAME, name.data(), 0, 0, 0) != 0) { // NOLINT(*-vararg)
        return;
    }
    while (g_table_lock.exchange(true, std::memory_order_acquire)) {
    }
    for (Slot& s : g_table) {
        if (!s.used.load(std::memory_order_relaxed)) {
            s.name = name;
            s.used.store(true, std::memory_order_relaxed);
        }
        if (std::memcmp(s.name.data(), name.data(), name.size()) == 0) {
            s.count.fetch_add(1, std::memory_order_relaxed);
            break;
        }
    }
    g_table_lock.store(false, std::memory_order_release);
}

struct Reporter {
    Reporter() = default;
    Reporter(Reporter const&) = delete;
    Reporter& operator=(Reporter const&) = delete;
    Reporter(Reporter&&) = delete;
    Reporter& operator=(Reporter&&) = delete;
    ~Reporter()
    {
        char const* const path =
            std::getenv("STYX_ALLOC_GUARD_OUT"); // NOLINT(*-mt-unsafe): at exit
        if (path == nullptr) {
            return;
        }
        int const fd =
            open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644); // NOLINT(*-vararg)
        if (fd < 0) {
            return;
        }
        constexpr std::size_t line_max = 96;
        std::array<char, line_max> line{};
        int n = std::snprintf(line.data(), line.size(), "armed=%d\n",
                              g_armed.load() ? 1 : 0); // NOLINT(*-vararg)
        [[maybe_unused]] ssize_t const w = ::write(fd, line.data(), static_cast<std::size_t>(n));
        for (Slot const& s : g_table) {
            if (!s.used.load()) {
                break;
            }
            n = std::snprintf(line.data(), line.size(), "thread=%.16s allocations=%lu\n",
                              s.name.data(), s.count.load()); // NOLINT(*-vararg)
            [[maybe_unused]] ssize_t const wrote =
                ::write(fd, line.data(), static_cast<std::size_t>(n));
        }
        close(fd);
    }
};
Reporter const g_reporter; // NOLINT(cert-err58-cpp): no exceptions here

} // namespace

extern "C" {

void* malloc(std::size_t n)
{
    if (t_resolving) {
        return arena_alloc(n);
    }
    resolve();
    count();
    return g_malloc(n);
}

void* calloc(std::size_t k, std::size_t n)
{
    if (t_resolving) {
        return arena_alloc(k * n); // zero-initialised, never reused
    }
    resolve();
    count();
    return g_calloc(k, n);
}

void* realloc(void* p, std::size_t n)
{
    resolve();
    count();
    if (in_arena(p)) {
        void* const q = g_malloc(n);
        if (q != nullptr) {
            auto const* b = static_cast<unsigned char const*>(p);
            auto const left = static_cast<std::size_t>(g_arena.data() + g_arena.size() - b);
            std::memcpy(q, p, n < left ? n : left);
        }
        return q;
    }
    return g_realloc(p, n);
}

void free(void* p)
{
    if (p == nullptr || in_arena(p)) {
        return;
    }
    resolve();
    g_free(p);
}

void* aligned_alloc(std::size_t a, std::size_t n)
{
    resolve();
    count();
    return g_aligned_alloc(a, n);
}

void* memalign(std::size_t a, std::size_t n)
{
    resolve();
    count();
    return g_memalign(a, n);
}

int posix_memalign(void** out, std::size_t a, std::size_t n)
{
    resolve();
    count();
    return g_posix_memalign(out, a, n);
}

void* valloc(std::size_t n)
{
    resolve();
    count();
    return g_valloc(n);
}

void* pvalloc(std::size_t n)
{
    resolve();
    count();
    return g_pvalloc(n);
}

ssize_t write(int fd, void const* buf, std::size_t n)
{
    resolve();
    if (fd == STDERR_FILENO && !g_armed.load(std::memory_order_relaxed)) {
        std::string_view const text(static_cast<char const*>(buf), n);
        if (text == "styx-engine: ready\n") {
            g_armed.store(true, std::memory_order_relaxed);
        }
    }
    return g_write(fd, buf, n);
}

} // extern "C"
