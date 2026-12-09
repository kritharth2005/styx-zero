#pragma once

// Feature 4 §6: merges decrypted inner packets into super-packets for one
// TUN write each. One per worker; reset after each flush; no allocation
// (all state is fixed-size members).
//
// A merged packet is handed to the sink as a writev-shaped list: the first
// packet whole, with its IP length, IPv4 header checksum and transport
// checksum field rewritten in place (§4.2), then the payload of every
// packet merged after it. Checksums are not verified (A2): the merged
// packet carries NEEDS_CSUM and the pseudo-header sum, and the kernel
// finishes it. Packets that cannot merge go out on their own, in order
// relative to their own flow's merged packets.

#include "styx/core/types.hpp"
#include "styx/io/headers.hpp"

#include <array>
#include <span>

namespace styx::io {

class CoalescerSink {
public:
    CoalescerSink() = default;
    CoalescerSink(CoalescerSink const&) = delete;
    CoalescerSink& operator=(CoalescerSink const&) = delete;
    CoalescerSink(CoalescerSink&&) = delete;
    CoalescerSink& operator=(CoalescerSink&&) = delete;
    virtual ~CoalescerSink() = default;

    // One TUN write: `vh`, then the pieces in order.
    virtual void write(VnetHdr const& vh, std::span<std::span<u8 const> const> pieces) noexcept = 0;
};

struct CoalescerConfig {
    bool udp = false;             // merge UDP too (only with TUN_F_USO4/6 in effect)
    u8 single_flags = 0;          // vnet flags of a packet written alone (A2: DATA_VALID or 0)
    usize max_bytes = max_ip_len; // IP total length of a merged packet
    usize max_segments = 64;
};

class Coalescer {
public:
    static constexpr usize table_size = 32;
    static constexpr usize segment_cap = 64;

    explicit Coalescer(CoalescerConfig const& cfg) noexcept;
    // Holds a pointer into its own table: neither copied nor moved.
    Coalescer(Coalescer const&) = delete;
    Coalescer& operator=(Coalescer const&) = delete;
    Coalescer(Coalescer&&) = delete;
    Coalescer& operator=(Coalescer&&) = delete;
    ~Coalescer() = default;

    // Offers one inner packet, exactly its IP length (no padding), with
    // the headers parse_inner found. The bytes must stay valid and
    // unchanged until the next flush(); a merged head is rewritten in
    // place at flush.
    void offer(std::span<u8> packet, InnerHeaders const& h, CoalescerSink& sink) noexcept;

    // Writes every open entry, oldest first, and empties the table.
    void flush(CoalescerSink& sink) noexcept;

    // Counters since construction.
    [[nodiscard]] u64 coalesced_writes() const noexcept { return coalesced_writes_; }
    [[nodiscard]] u64 single_writes() const noexcept { return single_writes_; }

private:
    // One entry per flow. §6 also puts the TCP acknowledgement number in the
    // key; here it is a merge condition instead, so a new acknowledgement
    // writes the flow's entry and starts another (same writes, same order
    // per flow; see tools/io-model/iomodel.py, coalesce()).
    struct FlowKey {
        std::array<u8, 32> addrs{}; // source then destination (IPv4 uses 8)
        u32 ports = 0;
        u8 family = 0;
        u8 l4 = 0;
        friend bool operator==(FlowKey const&, FlowKey const&) = default;
    };

    struct Entry {
        FlowKey key;
        u64 hash = 0;
        u64 age = 0;         // order of creation, for oldest-first
        bool live = false;   // holds packets
        bool used = false;   // ever used since the last reset (probing stops at !used)
        bool closed = false; // ended with PSH or a short segment
        bool psh = false;    // the last packet merged had PSH
        InnerHeaders h;
        std::span<u8> head; // the first packet
        u32 ack = 0;
        u32 next_seq = 0;
        u16 gso_size = 0;
        usize ip_len = 0;                                     // IP total length if written now
        usize count = 0;                                      // packets merged, the head included
        std::array<std::span<u8 const>, segment_cap> tails{}; // payloads after the head
    };

    [[nodiscard]] static u64 hash_of(FlowKey const& k) noexcept;
    [[nodiscard]] static FlowKey key_of(std::span<u8 const> p, InnerHeaders const& h) noexcept;
    [[nodiscard]] static bool same_flow(Entry const& e, std::span<u8 const> p,
                                        InnerHeaders const& h) noexcept;
    [[nodiscard]] bool candidate(std::span<u8 const> p, InnerHeaders const& h) const noexcept;
    [[nodiscard]] bool can_merge(Entry const& e, std::span<u8 const> p,
                                 InnerHeaders const& h) const noexcept;
    Entry* find(FlowKey const& k, u64 hash) noexcept;
    Entry* insert(FlowKey const& k, u64 hash, CoalescerSink& sink) noexcept;
    void offer_slow(std::span<u8> packet, InnerHeaders const& h, CoalescerSink& sink) noexcept;
    static void append(Entry& e, std::span<u8> packet, InnerHeaders const& h) noexcept;
    void start(Entry& e, std::span<u8> p, InnerHeaders const& h) noexcept;
    void write_entry(Entry& e, CoalescerSink& sink) noexcept;
    void write_single(std::span<u8 const> p, CoalescerSink& sink) noexcept;

    CoalescerConfig cfg_;
    std::array<Entry, table_size> table_{};
    usize live_ = 0;
    usize used_ = 0;
    Entry* last_ = nullptr; // the entry the last candidate went to
    u64 clock_ = 0;
    u64 coalesced_writes_ = 0;
    u64 single_writes_ = 0;
    std::array<std::span<u8 const>, segment_cap + 1> iov_{};
};

} // namespace styx::io
