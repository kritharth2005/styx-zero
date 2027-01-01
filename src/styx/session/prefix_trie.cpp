#include "styx/session/prefix_trie.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/peer_id.hpp"

#include <urcu/urcu-memb.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <new>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace styx::session {
namespace {

using Key = std::array<u64, 2>;

constexpr u32 word_bits = 64;
constexpr u32 key_bits = 2 * word_bits;
constexpr u32 top_byte_shift = word_bits - 8;

constexpr u8 bits_of(proto::IpFamily f) noexcept
{
    return f == proto::IpFamily::v4 ? 32 : 128;
}

// Bit i of the key, 0 being the most significant.
u32 bit(Key const& k, u32 i) noexcept
{
    STYX_ASSERT(i < key_bits);
    return static_cast<u32>(k.at(i / word_bits) >> (word_bits - 1 - (i % word_bits))) & 1U;
}

Key mask(u32 cidr) noexcept
{
    auto const word = [](u32 n) noexcept {
        return n == 0 ? u64{0} : ~u64{0} << (word_bits - n);
    };
    return {word(std::min(cidr, word_bits)), word(cidr > word_bits ? cidr - word_bits : 0)};
}

Key masked(Key const& k, u32 cidr) noexcept
{
    Key const m = mask(cidr);
    return {k[0] & m[0], k[1] & m[1]};
}

bool same_prefix(Key const& a, Key const& b, u32 cidr) noexcept
{
    Key const m = mask(cidr);
    return ((a[0] ^ b[0]) & m[0]) == 0 && ((a[1] ^ b[1]) & m[1]) == 0;
}

// Leading bits a and b share, at most `limit`.
u32 common_bits(Key const& a, Key const& b, u32 limit) noexcept
{
    u64 const x0 = a[0] ^ b[0];
    u64 const x1 = a[1] ^ b[1];
    auto const n = static_cast<u32>(x0 != 0 ? std::countl_zero(x0)
                                            : static_cast<int>(word_bits) + std::countl_zero(x1));
    return std::min(n, limit);
}

} // namespace

PrefixTrie::Node* PrefixTrie::new_node() noexcept
{
    // Owned by the trie once linked; remove() frees it through call_rcu.
    return new (std::nothrow) Node; // NOLINT(cppcoreguidelines-owning-memory)
}

PrefixTrie::~PrefixTrie()
{
    // Callbacks still queued for unlinked nodes run first; then no reader remains.
    urcu_memb_barrier();
    free_subtree(root4_.load(std::memory_order_relaxed));
    free_subtree(root6_.load(std::memory_order_relaxed));
}

PrefixTrie::Key PrefixTrie::key_of(std::span<u8 const> addr) noexcept
{
    STYX_ASSERT(addr.size() <= 16);
    Key k{};
    for (usize i = 0; i < addr.size(); ++i) {
        k.at(i / 8) |= u64{addr[i]} << (top_byte_shift - (8 * (i % 8)));
    }
    return k;
}

std::atomic<PrefixTrie::Node*>& PrefixTrie::root(proto::IpFamily f) noexcept
{
    return f == proto::IpFamily::v4 ? root4_ : root6_;
}

std::atomic<PrefixTrie::Node*> const& PrefixTrie::root(proto::IpFamily f) const noexcept
{
    return f == proto::IpFamily::v4 ? root4_ : root6_;
}

std::optional<PeerId> PrefixTrie::lookup(proto::IpFamily family,
                                         std::span<u8 const> addr) const noexcept
{
    Key const k = key_of(addr);
    u8 const top = bits_of(family);
    u32 found = no_peer;
    Node const* n = root(family).load(std::memory_order_acquire);
    while (n != nullptr && same_prefix(n->key, k, n->cidr)) {
        u32 const p = n->peer.load(std::memory_order_acquire);
        found = p != no_peer ? p : found;
        if (n->cidr == top) {
            break;
        }
        n = n->child.at(bit(k, n->cidr)).load(std::memory_order_acquire);
    }
    if (found == no_peer) {
        return std::nullopt;
    }
    return PeerId{found};
}

bool PrefixTrie::insert(IpPrefix const& prefix, PeerId peer) noexcept
{
    STYX_ASSERT(static_cast<u32>(peer) != no_peer);
    u32 const cidr = prefix.bits;
    Key const k = masked(key_of(prefix.address), cidr);
    std::atomic<Node*>* link = &root(prefix.family);
    Node* n = link->load(std::memory_order_relaxed);
    while (n != nullptr && n->cidr <= cidr && same_prefix(n->key, k, n->cidr)) {
        if (n->cidr == cidr) {
            n->peer.store(static_cast<u32>(peer), std::memory_order_release);
            return true;
        }
        link = &n->child.at(bit(k, n->cidr));
        n = link->load(std::memory_order_relaxed);
    }
    Node* const fresh = new_node();
    if (fresh == nullptr) {
        return false;
    }
    fresh->key = k;
    fresh->cidr = static_cast<u8>(cidr);
    fresh->peer.store(static_cast<u32>(peer), std::memory_order_relaxed);
    if (n == nullptr) {
        link->store(fresh, std::memory_order_release);
        return true;
    }
    u32 const common = common_bits(n->key, k, std::min<u32>(n->cidr, cidr));
    if (common == cidr) {
        // The new prefix covers n: it goes between n and its parent.
        fresh->child.at(bit(n->key, cidr)).store(n, std::memory_order_relaxed);
        link->store(fresh, std::memory_order_release);
        return true;
    }
    Node* const fork = new_node();
    if (fork == nullptr) {
        delete fresh; // NOLINT(cppcoreguidelines-owning-memory): never published
        return false;
    }
    fork->key = masked(k, common);
    fork->cidr = static_cast<u8>(common);
    fork->child.at(bit(n->key, common)).store(n, std::memory_order_relaxed);
    fork->child.at(bit(k, common)).store(fresh, std::memory_order_relaxed);
    link->store(fork, std::memory_order_release);
    return true;
}

bool PrefixTrie::remove(IpPrefix const& prefix) noexcept
{
    u32 const cidr = prefix.bits;
    Key const k = masked(key_of(prefix.address), cidr);
    // The links above n: one per node, at most one node per prefix length.
    std::array<std::atomic<Node*>*, key_bits + 1> path{};
    usize depth = 0;
    std::atomic<Node*>* link = &root(prefix.family);
    Node* n = link->load(std::memory_order_relaxed);
    while (n != nullptr && n->cidr < cidr && same_prefix(n->key, k, n->cidr)) {
        path.at(depth++) = link;
        link = &n->child.at(bit(k, n->cidr));
        n = link->load(std::memory_order_relaxed);
    }
    if (n == nullptr || n->cidr != cidr || !same_prefix(n->key, k, cidr) ||
        n->peer.load(std::memory_order_relaxed) == no_peer) {
        return false;
    }
    n->peer.store(no_peer, std::memory_order_release);
    // Unlink nodes left without a peer and with fewer than two children.
    for (;;) {
        if (n->peer.load(std::memory_order_relaxed) != no_peer) {
            break;
        }
        Node* const c0 = n->child[0].load(std::memory_order_relaxed);
        Node* const c1 = n->child[1].load(std::memory_order_relaxed);
        if (c0 != nullptr && c1 != nullptr) {
            break;
        }
        link->store(c0 != nullptr ? c0 : c1, std::memory_order_release);
        urcu_memb_call_rcu(&n->head, &PrefixTrie::reclaim);
        if (c0 != nullptr || c1 != nullptr || depth == 0) {
            break;
        }
        link = path.at(--depth);
        n = link->load(std::memory_order_relaxed);
    }
    return true;
}

std::vector<IpPrefix> PrefixTrie::prefixes_of(PeerId peer) const
{
    std::vector<IpPrefix> out;
    std::vector<std::pair<Node const*, proto::IpFamily>> stack;
    for (auto const f : {proto::IpFamily::v4, proto::IpFamily::v6}) {
        if (Node const* r = root(f).load(std::memory_order_relaxed)) {
            stack.emplace_back(r, f);
        }
    }
    while (!stack.empty()) {
        auto const [n, f] = stack.back();
        stack.pop_back();
        if (n->peer.load(std::memory_order_relaxed) == static_cast<u32>(peer)) {
            IpPrefix p;
            p.family = f;
            p.bits = n->cidr;
            for (usize i = 0; i < p.address.size(); ++i) {
                p.address.at(i) =
                    static_cast<u8>(n->key.at(i / 8) >> (top_byte_shift - (8 * (i % 8))));
            }
            out.push_back(p);
        }
        for (auto const& c : n->child) {
            if (Node const* cn = c.load(std::memory_order_relaxed)) {
                stack.emplace_back(cn, f);
            }
        }
    }
    return out;
}

usize PrefixTrie::remove_peer(PeerId peer)
{
    usize n = 0;
    // Control thread, not the data path: the list may allocate.
    for (IpPrefix const& p : prefixes_of(peer)) {
        n += remove(p) ? 1 : 0;
    }
    return n;
}

void PrefixTrie::reclaim(rcu_head* h) noexcept
{
    // Pointer-interconvertible: `head` is the first member of a standard-layout struct.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,cppcoreguidelines-owning-memory)
    delete reinterpret_cast<Node*>(h);
}

void PrefixTrie::free_subtree(Node* n) noexcept
{
    // Rotate left children up until there are none, then free: no recursion, no stack.
    while (n != nullptr) {
        Node* const left = n->child[0].load(std::memory_order_relaxed);
        if (left != nullptr) {
            n->child[0].store(left->child[1].load(std::memory_order_relaxed),
                              std::memory_order_relaxed);
            left->child[1].store(n, std::memory_order_relaxed);
            n = left;
            continue;
        }
        Node* const right = n->child[1].load(std::memory_order_relaxed);
        delete n; // NOLINT(cppcoreguidelines-owning-memory)
        n = right;
    }
}

} // namespace styx::session
