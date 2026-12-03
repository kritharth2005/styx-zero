#include "styx/engine/args.hpp"

#include <gtest/gtest.h>

#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace styx::engine {
namespace {

// Owns argv strings for parse_args, which takes main()'s char* const*.
class Argv {
public:
    Argv(std::initializer_list<std::string_view> args)
    {
        strings_.emplace_back("styx-engine");
        for (auto const a : args) {
            strings_.emplace_back(a);
        }
        for (auto& s : strings_) {
            ptrs_.push_back(s.data());
        }
    }
    [[nodiscard]] std::span<char* const> span() const { return ptrs_; }

private:
    std::vector<std::string> strings_;
    std::vector<char*> ptrs_;
};

TEST(ArgsTest, ConfigIsRequired)
{
    auto const r = parse_args(Argv{}.span());
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().message, "--config is required");
}

TEST(ArgsTest, ParsesConfig)
{
    Argv const argv{"--config", "/etc/styx/engine.conf"};
    auto const r = parse_args(argv.span());
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->command, Command::run);
    EXPECT_EQ(r->config_path, "/etc/styx/engine.conf");
}

TEST(ArgsTest, ConfigNeedsAValue)
{
    EXPECT_EQ(parse_args(Argv{"--config"}.span()).error().message, "--config needs a value");
    EXPECT_EQ(parse_args(Argv{"--config", ""}.span()).error().message, "--config needs a value");
}

TEST(ArgsTest, ConfigTwiceIsAnError)
{
    Argv const argv{"--config", "a", "--config", "b"};
    EXPECT_EQ(parse_args(argv.span()).error().message, "--config given twice");
}

TEST(ArgsTest, HelpAndVersion)
{
    EXPECT_EQ(parse_args(Argv{"--help"}.span())->command, Command::help);
    EXPECT_EQ(parse_args(Argv{"--version"}.span())->command, Command::version);
    EXPECT_EQ(parse_args(Argv{"--config", "x", "--help"}.span())->command, Command::help);
}

// CF-1 at the parser: an option the parser does not list is refused, test
// hook names included. The release-audit tests check the built binary.
TEST(ArgsTest, UnknownOptionsAreRefused)
{
    for (std::string_view const opt : {"--test-ephemeral", "-c", "--config=x", "--verbose", "-"}) {
        Argv const argv{"--config", "x", opt};
        auto const r = parse_args(argv.span());
        ASSERT_FALSE(r.has_value()) << opt;
        EXPECT_EQ(r.error().message, "unknown option") << opt;
        EXPECT_EQ(r.error().arg, opt);
    }
}

TEST(ArgsTest, PositionalArgumentsAreRefused)
{
    Argv const argv{"--config", "x", "extra"};
    auto const r = parse_args(argv.span());
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().message, "unexpected argument");
    EXPECT_EQ(r.error().arg, "extra");
}

} // namespace
} // namespace styx::engine
