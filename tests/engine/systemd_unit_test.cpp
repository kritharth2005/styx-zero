// Feature 2 §8.4: packaging/styx-engine.service's LimitMEMLOCK covers the
// locked memory the engine needs at the largest MaxPeers the config
// accepts, so the unit never needs editing when MaxPeers grows. Also pins
// the unit's other §8.4 settings.

#include "styx/core/types.hpp"
#include "styx/engine/config.hpp"
#include "styx/session/memlock.hpp"

#include <gtest/gtest.h>

#include <fstream>
#include <map>
#include <string>

#ifndef STYX_SOURCE_DIR
#error "STYX_SOURCE_DIR must be defined by the build"
#endif

namespace styx::engine {
namespace {

std::map<std::string, std::string> service_settings()
{
    std::ifstream in(STYX_SOURCE_DIR "/packaging/styx-engine.service");
    EXPECT_TRUE(in) << "cannot open packaging/styx-engine.service";
    std::map<std::string, std::string> kv;
    std::string line;
    while (std::getline(in, line)) {
        auto const eq = line.find('=');
        if (line.empty() || line[0] == '#' || line[0] == '[' || eq == std::string::npos) {
            continue;
        }
        kv[line.substr(0, eq)] = line.substr(eq + 1);
    }
    return kv;
}

TEST(SystemdUnitTest, LimitMemlockCoversTheLargestMaxPeers)
{
    auto kv = service_settings();
    ASSERT_TRUE(kv.contains("LimitMEMLOCK"));
    u64 const limit = std::stoull(kv["LimitMEMLOCK"]);
    auto const budget = session::memlock_budget(max_max_peers);
    RecordProperty("memlock_bytes_at_max_peers", std::to_string(budget.total()));
    RecordProperty("memlock_bytes_at_default_peers",
                   std::to_string(session::memlock_budget(EngineConfig{}.max_peers).total()));
    EXPECT_GE(limit, budget.total())
        << "MaxPeers " << max_max_peers << " locks " << budget.total() << " bytes";
    // Within 1 MiB of the need: the limit is computed, not a guess.
    EXPECT_LT(limit, budget.total() + (u64{1} << 20));
}

TEST(SystemdUnitTest, SettingsOfSection8_4)
{
    auto kv = service_settings();
    EXPECT_EQ(kv["Type"], "notify");
    EXPECT_EQ(kv["ExecStart"], "/usr/sbin/styx-engine --config /etc/styx/engine.conf");
    EXPECT_EQ(kv["Restart"], "on-failure");
    EXPECT_EQ(kv["RestartSec"], "1");
    EXPECT_EQ(kv["RestartPreventExitStatus"], "2");
    EXPECT_EQ(kv["WatchdogSec"], "10");
    EXPECT_EQ(kv["OOMScoreAdjust"], "-900");
    EXPECT_EQ(kv["CapabilityBoundingSet"], "CAP_NET_ADMIN CAP_IPC_LOCK");
    EXPECT_EQ(kv["RuntimeDirectory"], "styx");
}

} // namespace
} // namespace styx::engine
