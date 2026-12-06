// main() for styx_netns_engine_test: every test runs in one network
// namespace of its own (netns_env.hpp).

#include "netns_env.hpp"

#include <gtest/gtest.h>

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    // gtest owns and deletes the environment.
    ::testing::AddGlobalTestEnvironment(
        new styx::netns_engine::OwnNetns); // NOLINT(*-owning-memory)
    return RUN_ALL_TESTS();
}
