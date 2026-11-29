#pragma once

// Deterministic randomness and indices for handshake tests. Test code only.

#include "styx/core/types.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/random.hpp"
#include "styx/session/sessions.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace styx::test {

// Hands out queued byte strings in order. A draw with nothing queued, or of a
// different length than the next item, fails the test: no handshake test
// may consume randomness it did not plan for.
class QueueRandom final : public session::RandomSource {
public:
    QueueRandom() = default;
    explicit QueueRandom(std::vector<std::vector<u8>> const& initial)
        : queue_(initial.begin(), initial.end())
    {
    }

    void push(std::vector<u8> bytes) { queue_.push_back(std::move(bytes)); }
    [[nodiscard]] usize pending() const { return queue_.size(); }
    // Discards the next queued item, for a draw that a test queued but the
    // code under test legitimately did not make.
    std::vector<u8> take_unused()
    {
        if (queue_.empty()) {
            ADD_FAILURE() << "take_unused with nothing queued";
            return {};
        }
        auto v = std::move(queue_.front());
        queue_.pop_front();
        return v;
    }
    [[nodiscard]] usize draws() const { return draws_; }

    void fill(std::span<u8> out) noexcept override
    {
        ++draws_;
        if (queue_.empty()) {
            ADD_FAILURE() << "unplanned random draw of " << out.size() << " bytes";
            std::ranges::fill(out, u8{0xEE});
            return;
        }
        auto const& next = queue_.front();
        if (next.size() != out.size()) {
            ADD_FAILURE() << "random draw of " << out.size() << " bytes, queued " << next.size();
        }
        std::ranges::fill(out, u8{0});
        std::copy_n(next.begin(), std::min(next.size(), out.size()), out.begin());
        queue_.pop_front();
    }

private:
    std::deque<std::vector<u8>> queue_;
    usize draws_ = 0;
};

// The allocated index; fails the test (and returns 0) if the table refused.
inline u32 must(std::optional<u32> index)
{
    if (!index) {
        ADD_FAILURE() << "IndexTable::allocate() failed";
        return 0;
    }
    return *index;
}

// Randomness for an IndexTable: hands out queued 32-bit values (as 4 bytes,
// little-endian), then counts up from `next`. Expects only 4-byte draws.
class IndexRandom final : public session::RandomSource {
public:
    explicit IndexRandom(u32 next = 0x1000)
        : next_(next)
    {
    }
    void push(u32 v) { queue_.push_back(v); }
    [[nodiscard]] usize draws() const { return draws_; }

    void fill(std::span<u8> out) noexcept override
    {
        ++draws_;
        if (out.size() != 4) {
            ADD_FAILURE() << "index draw of " << out.size() << " bytes";
            std::ranges::fill(out, u8{0});
            return;
        }
        u32 v = next_;
        if (queue_.empty()) {
            ++next_;
        } else {
            v = queue_.front();
            queue_.pop_front();
        }
        for (usize i = 0; i < 4; ++i) {
            out[i] = static_cast<u8>(v >> (8U * i));
        }
    }

private:
    std::deque<u32> queue_;
    u32 next_;
    usize draws_ = 0;
};

// A real IndexTable whose draws are queued indices, then values counting
// up from 0x1000. Pass `table` to the engine.
struct TestIndices {
    explicit TestIndices(usize max_live = 1024)
        : table(max_live, rng)
    {
    }
    void push(u32 index) { rng.push(index); }

    IndexRandom rng;
    session::IndexTable table;
};

// An index table and a session table, for a handshake engine: pass `table`
// and `*sessions`. The keypair slab is small by default, so tests fit the
// 8 MiB RLIMIT_MEMLOCK of an unprivileged user.
struct TestTables : TestIndices {
    explicit TestTables(usize max_peers = 4, usize keypair_slots = 64)
        : TestIndices(std::max<usize>(1024, session::SessionTable::indices_needed(max_peers)))
        , sessions(session::SessionTable::create(
                       {.max_peers = max_peers, .keypair_slots = keypair_slots}, table)
                       .value())
    {
    }
    std::unique_ptr<session::SessionTable> sessions;
};

} // namespace styx::test
