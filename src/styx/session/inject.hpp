#pragma once

// Test switches of the fault-point copy of styx::session, which only
// styx-engine-testhooks and its tests link (styx/os/inject.hpp). Absent elsewhere.

namespace styx::session {

#if STYX_FAULT_POINTS
// Feature 5 E1: data packets skip the AEAD and carry an all-zero tag.
// Set before any thread starts.
extern bool null_aead; // NOLINT(cppcoreguidelines-avoid-non-const-global-variables): test switch
#endif

} // namespace styx::session
