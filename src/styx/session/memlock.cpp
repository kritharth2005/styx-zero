#include "styx/session/memlock.hpp"

#include "styx/core/types.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/sessions.hpp"

#include <algorithm>
#include <cstddef>
#include <format>
#include <span>

namespace styx::session {

MemlockBudget memlock_budget(usize max_peers, usize keypair_slots) noexcept
{
    usize const slots =
        keypair_slots != 0 ? keypair_slots : SessionTable::keypair_slots_for(max_peers);
    return {.max_peers = max_peers,
            .keypair_slab = SessionTable::locked_bytes(slots),
            .handshake_secrets = HandshakeEngine::locked_bytes(max_peers)};
}

usize MemlockError::describe(std::span<char> out) const noexcept
{
    if (out.empty()) {
        return 0;
    }
    usize n = cause.describe_cause(out);
    // format_to_n writes into the caller's buffer: no allocation, and the
    // format string is checked at compile time, so nothing here can throw.
    auto const rest = out.subspan(n);
    auto const r = std::format_to_n(
        rest.data(), static_cast<std::ptrdiff_t>(rest.size() - 1),
        "; for {} peers the engine locks {} bytes at startup (keypair slab {}, handshake "
        "secrets {}): raise RLIMIT_MEMLOCK to at least {} bytes (LimitMEMLOCK= under systemd) "
        "or grant CAP_IPC_LOCK",
        budget.max_peers, budget.total(), budget.keypair_slab, budget.handshake_secrets,
        budget.total());
    n += std::min(static_cast<usize>(r.size), rest.size() - 1);
    out[n] = '\0';
    return n;
}

} // namespace styx::session
