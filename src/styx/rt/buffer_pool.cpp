#include "styx/rt/buffer_pool.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/memory.hpp"
#include "styx/rt/mpsc_ring.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <expected>
#include <memory>
#include <new>
#include <span>
#include <utility>

#if STYX_POOL_POISONING
#include <sanitizer/asan_interface.h>
#endif

namespace styx::rt {

namespace {

os::Error out_of_memory() noexcept
{
    return os::Error{.call = "operator new", .code = ENOMEM};
}

} // namespace

std::expected<BufferPool, os::Error> BufferPool::create(u32 worker, PoolConfig const& cfg) noexcept
{
    STYX_ASSERT(worker < max_pool_workers);
    std::unique_ptr<State> state(new (std::nothrow) State{});
    if (!state) {
        return std::unexpected(out_of_memory());
    }
    for (SizeClass const c : {SizeClass::small, SizeClass::large}) {
        u32 const count = c == SizeClass::small ? cfg.small_count : cfg.large_count;
        STYX_ASSERT(count >= 1);
        STYX_ASSERT(count < max_pool_slots);
        Class& k =
            c == SizeClass::large ? std::get<1>(state->classes) : std::get<0>(state->classes);
        k.stride = stride(c);
        k.count = count;

        auto mem = os::PacketMemory::map(usize{count} * k.stride);
        if (!mem) {
            return std::unexpected(mem.error());
        }
        k.mem = std::move(*mem);
        k.region = std::span<u8>(k.mem.data(), usize{count} * k.stride);

        k.stack.reset(new (std::nothrow) u32[count]);    // NOLINT(*-owning-memory)
        k.meta.reset(new (std::nothrow) BufMeta[count]); // NOLINT(*-owning-memory)
        k.returns = MpscRing<BufId>::create(count);
#if STYX_POOL_CHECKS
        k.generation.reset(new (std::nothrow) u32[count]()); // NOLINT(*-owning-memory)
        if (!k.generation) {
            return std::unexpected(out_of_memory());
        }
#endif
        if (!k.stack || !k.meta || !k.returns) {
            return std::unexpected(out_of_memory());
        }
        // Stack order: slot 0 on top, so the first buffers handed out are
        // the lowest addresses.
        std::span<u32> const stack(k.stack.get(), count);
        for (u32 i = 0; i < count; ++i) {
            stack[i] = count - 1 - i;
        }
        k.top = count;
#if STYX_POOL_POISONING
        ASAN_POISON_MEMORY_REGION(k.region.data(), k.region.size());
#endif
    }
    return BufferPool(worker, std::move(state));
}

bool BufferPool::refill(Class& k) noexcept
{
    std::array<BufId, refill_batch> got{};
    usize const n = returns(k).pop_batch(std::span{got});
    for (usize i = 0; i < n; ++i) {
        BufId const id = got[i]; // NOLINT(*-constant-array-index): i < n <= refill_batch
        STYX_ASSERT(id.worker() == worker_);
        STYX_ASSERT(&cls(id.size_class()) == &k);
        STYX_ASSERT(id.slot() < k.count);
#if STYX_POOL_CHECKS
        // free_remote moved the generation to the next even value.
        STYX_ASSERT(k.generation[id.slot()] == id.generation_ + 1);
#endif
        STYX_ASSERT(k.top < k.count);
        k.stack[k.top++] = id.slot();
    }
    return n > 0;
}

void BufferPool::reclaim() noexcept
{
    check_owner();
    for (Class& k : state_->classes) {
        while (refill(k)) {
        }
    }
}

void BufferPool::note_exhausted(SizeClass c) noexcept
{
    // One writer: load and store, no read-modify-write.
    std::atomic<u64>& n = exhausted_counter(c);
    n.store(n.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
}

} // namespace styx::rt
