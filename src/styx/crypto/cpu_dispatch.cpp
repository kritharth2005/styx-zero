#include "styx/crypto/cpu_dispatch.hpp"

#include <EverCrypt_AutoConfig2.h>

namespace styx::crypto {

void init_cpu_dispatch() noexcept
{
    EverCrypt_AutoConfig2_init();
}

} // namespace styx::crypto
