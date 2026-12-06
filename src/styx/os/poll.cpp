#include "styx/os/poll.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"

#include <sys/epoll.h> // IWYU pragma: keep (EPOLLIN, EPOLLOUT in the static_assert)
#include <sys/poll.h>

#include <array>
#include <span>

namespace styx::os {

static_assert(EPOLLIN == POLLIN && EPOLLOUT == POLLOUT, "Watch::events uses the epoll bits");

bool any_ready(std::span<Watch const> watches) noexcept
{
    std::array<pollfd, 8> p{};
    STYX_ASSERT(watches.size() <= p.size());
    for (usize i = 0; i < watches.size(); ++i) {
        Watch const& w = watches[i];
        // A negative fd is ignored by poll(2): that is how 0 events skips one.
        p.at(i) = pollfd{
            .fd = w.events == 0 ? -1 : w.fd, .events = static_cast<short>(w.events), .revents = 0};
    }
    // Every signal is blocked in every thread (§8.1 step 1), so no EINTR;
    // the fds are the engine's own, so any other failure is a bug.
    int const n = ::poll(p.data(), static_cast<nfds_t>(watches.size()), 0);
    STYX_ASSERT(n >= 0);
    return n > 0;
}

} // namespace styx::os
