// LockedArray<T> (§4.3): elements constructed in place in one locked region,
// destroyed last first with the array, never moved.
#include "styx/crypto/locked_array.hpp"
#include "styx/crypto/locked_memory.hpp"

#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <utility>
#include <vector>

namespace styx::crypto {
namespace {

struct Tracked {
    Tracked(std::vector<int>& log, int id) noexcept
        : log_(&log)
        , id_(id)
    {
    }
    ~Tracked() { log_->push_back(id_); }
    Tracked(Tracked const&) = delete;
    Tracked& operator=(Tracked const&) = delete;
    Tracked(Tracked&&) = delete;
    Tracked& operator=(Tracked&&) = delete;

    [[nodiscard]] int id() const noexcept { return id_; }

private:
    std::vector<int>* log_;
    int id_;
};

TEST(LockedArrayTest, ConstructsInPlaceAndDestroysLastFirst)
{
    std::vector<int> destroyed;
    {
        auto a = LockedArray<Tracked>::create(3);
        ASSERT_TRUE(a.has_value());
        EXPECT_EQ(a->capacity(), 3U);
        Tracked const& first = a->emplace_back(destroyed, 1);
        (void)a->emplace_back(destroyed, 2);
        (void)a->emplace_back(destroyed, 3);
        a->pop_back();
        EXPECT_EQ(destroyed, std::vector<int>{3});
        (void)a->emplace_back(destroyed, 4);
        EXPECT_EQ(a->size(), 3U);

        // Moving the array keeps every element where it is.
        LockedArray<Tracked> const moved = std::move(*a);
        EXPECT_EQ(&moved[0], &first);
        EXPECT_EQ(moved[2].id(), 4);
        EXPECT_EQ(a->size(), 0U); // NOLINT(bugprone-use-after-move): checks the moved-from state
    }
    EXPECT_EQ(destroyed, (std::vector<int>{3, 4, 2, 1}));
}

TEST(LockedArrayTest, BytesForIsCapacityTimesSize)
{
    static_assert(LockedArray<u64>::bytes_for(10) == 80);
    EXPECT_EQ(LockedRegion::rounded_size(1), LockedRegion::rounded_size(4096));
}

} // namespace
} // namespace styx::crypto
