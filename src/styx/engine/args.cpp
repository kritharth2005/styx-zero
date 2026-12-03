#include "styx/engine/args.hpp"

#include "styx/core/types.hpp"

#include <expected>
#include <span>
#include <string_view>

namespace styx::engine {

std::expected<Args, ArgsError> parse_args(std::span<char* const> argv) noexcept
{
    Args args;
    bool have_config = false;
    for (usize i = 1; i < argv.size(); ++i) {
        std::string_view const a = argv[i];
        if (a == "--help") {
            return Args{.command = Command::help, .config_path = {}};
        }
        if (a == "--version") {
            return Args{.command = Command::version, .config_path = {}};
        }
        if (a == "--config") {
            if (have_config) {
                return std::unexpected(ArgsError{.message = "--config given twice", .arg = {}});
            }
            if (i + 1 >= argv.size() || std::string_view(argv[i + 1]).empty()) {
                return std::unexpected(ArgsError{.message = "--config needs a value", .arg = {}});
            }
            args.config_path = argv[++i];
            have_config = true;
            continue;
        }
        if (a.starts_with('-')) {
            return std::unexpected(ArgsError{.message = "unknown option", .arg = a});
        }
        return std::unexpected(ArgsError{.message = "unexpected argument", .arg = a});
    }
    if (!have_config) {
        return std::unexpected(ArgsError{.message = "--config is required", .arg = {}});
    }
    return args;
}

} // namespace styx::engine
