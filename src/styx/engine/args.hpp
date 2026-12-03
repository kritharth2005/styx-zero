#pragma once

// styx-engine's command line (feature 2 §8.1 step 2), parsed by hand: no
// option library, and nothing the parser does not list is accepted.

#include <cstdint>
#include <expected>
#include <span>
#include <string_view>

namespace styx::engine {

inline constexpr std::string_view usage_text = "usage: styx-engine --config PATH\n"
                                               "       styx-engine --help | --version\n";

enum class Command : std::uint8_t { run, help, version };

struct Args {
    Command command = Command::run;
    std::string_view config_path; // set when command == run
};

struct ArgsError {
    std::string_view message; // "unknown option", "--config needs a value", ...
    std::string_view arg;     // the offending argument; may be empty
};

// `argv` as main() received it; argv[0] is skipped. The views in the
// result point into argv.
[[nodiscard]] std::expected<Args, ArgsError> parse_args(std::span<char* const> argv) noexcept;

} // namespace styx::engine
