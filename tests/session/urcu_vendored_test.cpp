// M0 check that the vendored liburcu (urcu-memb flavour) builds, links and
// runs the operations feature 1 §4.3 relies on: publication under a
// read-side critical section, grace periods and deferred reclamation with
// call_rcu. Not a test of Styx code; keypair reclamation tests come in M4.
#include <urcu/urcu-memb.h>

#include <gtest/gtest.h>

#include <atomic>
#include <thread>

namespace {

struct Node {
    int value;
    rcu_head head;
};

// call_rcu callbacks receive only the rcu_head, so the result has to be
// reachable without a context pointer.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
std::atomic<int> reclaimed{0};

// liburcu's C API passes ownership through a bare rcu_head*; there is no
// owner<> type to carry it. Test-only: Styx frees keypairs into a slab.
void reclaim(rcu_head* head)
{
    Node* const node = caa_container_of(head, Node, head);
    reclaimed.fetch_add(node->value, std::memory_order_relaxed);
    delete node; // NOLINT(cppcoreguidelines-owning-memory)
}

TEST(UrcuVendoredTest, PublishReadAndDeferredReclaim)
{
    reclaimed.store(0, std::memory_order_relaxed);
    urcu_memb_register_thread();

    Node* slot = nullptr;
    Node* const fresh = new Node{7, {}}; // NOLINT(cppcoreguidelines-owning-memory)
    rcu_assign_pointer(slot, fresh);

    urcu_memb_read_lock();
    Node const* seen = rcu_dereference(slot);
    int const value = seen != nullptr ? seen->value : -1;
    urcu_memb_read_unlock();
    EXPECT_EQ(value, 7);

    Node* const old = rcu_xchg_pointer(&slot, nullptr);
    urcu_memb_call_rcu(&old->head, reclaim);

    // Leave the read side so call_rcu's grace period can complete, then wait
    // for every queued callback.
    urcu_memb_unregister_thread();
    urcu_memb_barrier();
    EXPECT_EQ(reclaimed.load(std::memory_order_relaxed), 7);
}

TEST(UrcuVendoredTest, SynchronizeWaitsForReaderOnAnotherThread)
{
    std::atomic<bool> in_section{false};
    std::atomic<bool> release{false};
    std::atomic<bool> left_section{false};

    std::thread reader([&] {
        urcu_memb_register_thread();
        urcu_memb_read_lock();
        in_section.store(true, std::memory_order_release);
        while (!release.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        left_section.store(true, std::memory_order_release);
        urcu_memb_read_unlock();
        urcu_memb_unregister_thread();
    });

    while (!in_section.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }

    std::thread releaser([&] { release.store(true, std::memory_order_release); });
    urcu_memb_synchronize_rcu();
    // The grace period cannot end while the reader is still inside.
    EXPECT_TRUE(left_section.load(std::memory_order_acquire));

    releaser.join();
    reader.join();
}

} // namespace
