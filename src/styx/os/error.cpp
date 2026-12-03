#include "styx/os/error.hpp"

#include <string.h> // NOLINT(modernize-deprecated-headers): strerrordesc_np is a GNU extension declared here

namespace styx::os {

char const* describe(Error const& e) noexcept
{
    // strerrordesc_np (glibc 2.32+) returns a static string and, unlike
    // strerror, touches no locale state, so it is safe from any thread.
    char const* const d = ::strerrordesc_np(e.code);
    return d != nullptr ? d : "unknown error";
}

} // namespace styx::os
