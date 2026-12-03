#include "styx/os/fd.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <utility>

namespace styx::os {
namespace {

bool is_open(int fd)
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): fcntl is variadic
    return ::fcntl(fd, F_GETFD) != -1;
}

int open_null()
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): open is variadic
    return ::open("/dev/null", O_RDONLY | O_CLOEXEC);
}

TEST(FdTest, ClosesOnDestruction)
{
    int raw = -1;
    {
        Fd const fd(open_null());
        raw = fd.get();
        ASSERT_TRUE(fd.valid());
        EXPECT_TRUE(is_open(raw));
    }
    EXPECT_FALSE(is_open(raw));
}

TEST(FdTest, MoveTransfersOwnership)
{
    Fd a(open_null());
    int const raw = a.get();
    Fd b(std::move(a));
    EXPECT_FALSE(a.valid()); // NOLINT(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    EXPECT_EQ(b.get(), raw);
    Fd c;
    c = std::move(b);
    EXPECT_EQ(c.get(), raw);
    EXPECT_TRUE(is_open(raw));
    c.reset();
    EXPECT_FALSE(c.valid());
    EXPECT_FALSE(is_open(raw));
}

TEST(FdTest, MoveAssignClosesTheOldDescriptor)
{
    Fd a(open_null());
    Fd b(open_null());
    int const old = a.get();
    a = std::move(b);
    EXPECT_FALSE(is_open(old));
    EXPECT_TRUE(is_open(a.get()));
}

} // namespace
} // namespace styx::os
