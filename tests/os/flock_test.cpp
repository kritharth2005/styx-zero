#include "styx/os/flock.hpp"

#include <stdlib.h> // NOLINT(modernize-deprecated-headers): mkdtemp is POSIX
#include <sys/stat.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <cerrno>
#include <cstdlib>
#include <string>

namespace styx::os {
namespace {

class FlockTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        std::string tmpl = ::testing::TempDir() + "styx-flock-XXXXXX";
        ASSERT_NE(::mkdtemp(tmpl.data()), nullptr);
        dir_ = tmpl;
    }
    void TearDown() override
    {
        ::unlink((dir_ + "/engine.lock").c_str());
        ::rmdir((dir_ + "/sub").c_str());
        ::rmdir(dir_.c_str());
    }
    [[nodiscard]] std::string const& dir() const { return dir_; }

private:
    std::string dir_;
};

TEST_F(FlockTest, SecondLockOnTheSameFileFails)
{
    std::string const path = dir() + "/engine.lock";
    auto first = lock_exclusive(path.c_str());
    ASSERT_TRUE(first.has_value());
    // A second open file description conflicts, as a second engine would.
    auto second = lock_exclusive(path.c_str());
    ASSERT_FALSE(second.has_value());
    EXPECT_STREQ(second.error().call, "flock");
    EXPECT_EQ(second.error().code, EWOULDBLOCK);
}

TEST_F(FlockTest, LockIsReleasedWithTheFd)
{
    std::string const path = dir() + "/engine.lock";
    {
        auto first = lock_exclusive(path.c_str());
        ASSERT_TRUE(first.has_value());
    }
    EXPECT_TRUE(lock_exclusive(path.c_str()).has_value());
}

TEST_F(FlockTest, LockFileIsPrivate)
{
    std::string const path = dir() + "/engine.lock";
    ASSERT_TRUE(lock_exclusive(path.c_str()).has_value());
    struct stat st{};
    ASSERT_EQ(::stat(path.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0077U, 0U);
}

TEST_F(FlockTest, MissingDirectoryIsAnOpenError)
{
    std::string const path = dir() + "/missing/engine.lock";
    auto r = lock_exclusive(path.c_str());
    ASSERT_FALSE(r.has_value());
    EXPECT_STREQ(r.error().call, "open");
    EXPECT_EQ(r.error().code, ENOENT);
}

TEST_F(FlockTest, EnsureDirectoryIsIdempotent)
{
    std::string const sub = dir() + "/sub";
    ASSERT_TRUE(ensure_directory(sub.c_str()).has_value());
    ASSERT_TRUE(ensure_directory(sub.c_str()).has_value());
    struct stat st{};
    ASSERT_EQ(::stat(sub.c_str(), &st), 0);
    EXPECT_TRUE(S_ISDIR(st.st_mode));
    EXPECT_EQ(st.st_mode & 0777U, 0700U);
}

} // namespace
} // namespace styx::os
