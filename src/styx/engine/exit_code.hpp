#pragma once

// styx-engine's exit codes (feature 2 §8.2). systemd restarts the engine
// on any failure except exit_usage (RestartPreventExitStatus=2, §8.4):
// restarting cannot fix a bad command line or config.

#include <cstdint>

namespace styx::engine {

enum ExitCode : std::uint8_t {
    exit_ok = 0,      // clean stop (SIGTERM, SIGINT), --help, --version
    exit_failure = 1, // a startup step failed; the message names the step
    exit_usage = 2,   // bad arguments, bad config, or another engine holds the lock
};

} // namespace styx::engine
