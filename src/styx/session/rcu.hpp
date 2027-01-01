#pragma once

// RCU for keypair publication and reclamation (feature 1 §4.3), over
// liburcu's urcu-memb flavour. Thin RAII wrappers so callers cannot forget
// to unlock or unregister.
//
// Contract for every thread that touches the data path or retires keypairs:
// - it is registered for its whole life (RcuThread);
// - encrypt(), decrypt() and commit() run inside one read-side critical
//   section (RcuReadLock), and the decrypt-to-commit pair of a packet stays
//   inside the same one, because the RxPacket points at its keypair.
//
// The read lock is an out-of-line call into liburcu (a thread-local counter
// update and a compiler barrier; urcu-memb's writers pay for grace periods
// with membarrier(2)). Styx does not define _LGPL_SOURCE to inline it.
// Callers take the lock once per batch, not per packet, so its cost is
// amortised over the batch (decision 0015).

#include <urcu/urcu-memb.h>

namespace styx::session {

class RcuThread {
public:
    RcuThread() noexcept { urcu_memb_register_thread(); }
    ~RcuThread() { urcu_memb_unregister_thread(); }
    RcuThread(RcuThread const&) = delete;
    RcuThread& operator=(RcuThread const&) = delete;
    RcuThread(RcuThread&&) = delete;
    RcuThread& operator=(RcuThread&&) = delete;
};

// Read sections this thread holds through RcuReadLock: an inline load for the
// per-packet asserts, where urcu_memb_read_ongoing() is a call (decision 0057).
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
inline thread_local int rcu_read_depth = 0;

class RcuReadLock {
public:
    RcuReadLock() noexcept
    {
        urcu_memb_read_lock();
        ++rcu_read_depth;
    }
    ~RcuReadLock()
    {
        --rcu_read_depth;
        urcu_memb_read_unlock();
    }
    RcuReadLock(RcuReadLock const&) = delete;
    RcuReadLock& operator=(RcuReadLock const&) = delete;
    RcuReadLock(RcuReadLock&&) = delete;
    RcuReadLock& operator=(RcuReadLock&&) = delete;
};

// Inside an RcuReadLock on this thread (Styx takes read sections only through it).
[[nodiscard]] inline bool in_rcu_read_section() noexcept
{
    return rcu_read_depth > 0;
}

// Waits until every keypair retired so far has been reclaimed (rcu_barrier).
// Never from inside a read-side section or an RCU callback.
inline void wait_for_reclamation() noexcept
{
    urcu_memb_barrier();
}

} // namespace styx::session
