#pragma once

// Deterministic randomness and indices for handshake tests. Test code only.

#include "styx/core/types.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/random.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <deque>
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

// Hands out queued indices, then counts up from 0x1000.
class QueueIndices final : public session::IndexAllocator {
public:
    void push(u32 index) { queue_.push_back(index); }

    [[nodiscard]] u32 allocate() noexcept override
    {
        if (queue_.empty()) {
            return next_++;
        }
        u32 const i = queue_.front();
        queue_.pop_front();
        return i;
    }
    void release(u32 /*index*/) noexcept override { ++released_; }
    [[nodiscard]] usize released() const { return released_; }

private:
    std::deque<u32> queue_;
    u32 next_ = 0x1000;
    usize released_ = 0;
};

} // namespace styx::test
