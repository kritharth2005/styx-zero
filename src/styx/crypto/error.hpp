#pragma once

#include "styx/core/types.hpp"

namespace styx::crypto {

// Failures caused by bad input. Both are normal results for packets from the
// network (docs/ENGINEERING.md, Errors): the caller drops the message.
enum class CryptoError : u8 {
    authentication_failed,  // AEAD or XAEAD tag did not verify
    all_zero_shared_secret, // X25519 result was 32 zero bytes (§2.1)
};

} // namespace styx::crypto
