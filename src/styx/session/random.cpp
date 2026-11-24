#include "styx/session/random.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"

#include <sys/random.h>

#include <cerrno>
#include <span>

namespace styx::session {

void SystemRandom::fill(std::span<u8> out) noexcept
{
    usize done = 0;
    while (done < out.size()) {
        auto const rest = out.subspan(done);
        auto const n = ::getrandom(rest.data(), rest.size(), 0);
        if (n < 0) {
            // EINTR is the only error to retry: flags are 0, so there is no
            // EAGAIN, and the kernel CSPRNG is ready after early boot.
            STYX_ASSERT(errno == EINTR);
            continue;
        }
        done += static_cast<usize>(n);
    }
}

} // namespace styx::session
