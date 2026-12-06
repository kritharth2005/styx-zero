#include "styx/os/fd.hpp"

#include <unistd.h>

namespace styx::os {

void Fd::reset() noexcept
{
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

} // namespace styx::os
