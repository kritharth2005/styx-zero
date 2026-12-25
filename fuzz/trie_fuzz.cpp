// Feature 5 §11.3 (M4): the allowed-IPs trie against a linear reference.
// Inserts, removals and lookups come from the input; any disagreement traps.

#include "styx/session/allowed_ips.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/prefix_trie.hpp"
#include "styx/session/rcu.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace {

using namespace styx;
using namespace styx::session;

void check(bool ok)
{
    if (!ok) {
        __builtin_trap();
    }
}

struct Entry {
    IpPrefix prefix;
    PeerId peer;
};

bool same(IpPrefix const& a, IpPrefix const& b)
{
    return a.family == b.family && a.bits == b.bits && a.address == b.address;
}

class Input {
public:
    explicit Input(std::span<u8 const> d)
        : data_(d)
    {
    }
    [[nodiscard]] bool empty() const { return data_.empty(); }
    u8 next()
    {
        if (data_.empty()) {
            return 0;
        }
        u8 const b = data_.front();
        data_ = data_.subspan(1);
        return b;
    }

private:
    std::span<u8 const> data_;
};

// Few distinct top bytes, so prefixes nest and overlap often.
std::array<u8, 16> address(Input& in)
{
    constexpr u8 first = 10;
    std::array<u8, 16> a{};
    a.front() = static_cast<u8>(first + (in.next() & 3U));
    for (usize i = 1; i < 4; ++i) {
        a.at(i) = in.next();
    }
    a.back() = in.next();
    return a;
}

IpPrefix prefix(Input& in)
{
    IpPrefix p;
    p.family = (in.next() & 1U) != 0 ? proto::IpFamily::v6 : proto::IpFamily::v4;
    usize const width = p.family == proto::IpFamily::v4 ? 32 : 128;
    p.bits = static_cast<u8>(in.next() % (width + 1));
    p.address = address(in);
    for (usize bit = p.bits; bit < 128; ++bit) {
        p.address.at(bit / 8) &= static_cast<u8>(~(0x80U >> (bit % 8)));
    }
    return p;
}

std::optional<PeerId> reference(std::vector<Entry> const& ref, proto::IpFamily f,
                                std::span<u8 const> addr)
{
    std::optional<PeerId> best;
    int best_bits = -1;
    for (Entry const& e : ref) {
        if (e.prefix.contains(f, addr) && e.prefix.bits > best_bits) {
            best = e.peer;
            best_bits = e.prefix.bits;
        }
    }
    return best;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    static RcuThread const rcu;
    Input in({data, size});
    // One trie for the run: its destructor waits for a grace period.
    static PrefixTrie trie;
    for (u32 p = 0; p < 4; ++p) {
        (void)trie.remove_peer(PeerId{p});
    }
    std::vector<Entry> ref;
    while (!in.empty()) {
        u8 const op = in.next() % 4;
        PeerId const peer{static_cast<u32>(in.next() % 4)};
        if (op == 0) {
            IpPrefix const p = prefix(in);
            check(trie.insert(p, peer));
            std::erase_if(ref, [&](Entry const& e) { return same(e.prefix, p); });
            ref.push_back({p, peer});
        } else if (op == 1) {
            IpPrefix const p = prefix(in);
            bool const had =
                std::erase_if(ref, [&](Entry const& e) { return same(e.prefix, p); }) != 0;
            check(trie.remove(p) == had);
        } else if (op == 2) {
            auto const n = std::erase_if(ref, [&](Entry const& e) { return e.peer == peer; });
            check(trie.prefixes_of(peer).empty() == (n == 0));
            check(trie.remove_peer(peer) == n);
            check(trie.prefixes_of(peer).empty());
        } else {
            auto const f = (in.next() & 1U) != 0 ? proto::IpFamily::v6 : proto::IpFamily::v4;
            auto const a = address(in);
            std::span<u8 const> const addr(a.data(), f == proto::IpFamily::v4 ? 4 : 16);
            RcuReadLock const lock;
            check(trie.lookup(f, addr) == reference(ref, f, addr));
        }
    }
    for (u32 p = 0; p < 4; ++p) {
        auto const mine =
            std::ranges::count_if(ref, [&](Entry const& e) { return e.peer == PeerId{p}; });
        check(trie.prefixes_of(PeerId{p}).size() == static_cast<usize>(mine));
    }
    return 0;
}
