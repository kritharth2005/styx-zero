#include "styx/session/allowed_ips.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>

#include <array>
#include <charconv>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>

namespace styx::session {
namespace {

constexpr unsigned all_bits = 0xFFU;

} // namespace

std::optional<IpPrefix> IpPrefix::parse(std::string_view text) noexcept
{
    auto const slash = text.find('/');
    if (slash == std::string_view::npos) {
        return std::nullopt;
    }
    auto const addr_text = text.substr(0, slash);
    auto const bits_text = text.substr(slash + 1);
    unsigned bits = 0;
    auto const [end, ec] =
        std::from_chars(bits_text.data(), bits_text.data() + bits_text.size(), bits);
    if (ec != std::errc{} || end != bits_text.data() + bits_text.size()) {
        return std::nullopt;
    }
    std::array<char, 64> buf{};
    if (addr_text.size() >= buf.size()) {
        return std::nullopt;
    }
    addr_text.copy(buf.data(), addr_text.size());

    IpPrefix p;
    if (inet_pton(AF_INET, buf.data(), p.address.data()) == 1) {
        p.family = proto::IpFamily::v4;
        if (bits > 32) {
            return std::nullopt;
        }
    } else if (inet_pton(AF_INET6, buf.data(), p.address.data()) == 1) {
        p.family = proto::IpFamily::v6;
        if (bits > 128) {
            return std::nullopt;
        }
    } else {
        return std::nullopt;
    }
    p.bits = static_cast<u8>(bits);
    // Clear the host bits, so `contains` can compare whole bytes.
    for (usize i = 0; i < p.address.size(); ++i) {
        usize const bit = i * 8;
        if (bit >= bits) {
            p.address.at(i) = 0;
        } else if (bit + 8 > bits) {
            p.address.at(i) &= static_cast<u8>(all_bits << (8 - (bits - bit)));
        }
    }
    return p;
}

bool IpPrefix::contains(proto::IpFamily f, std::span<u8 const> addr) const noexcept
{
    if (f != family) {
        return false;
    }
    usize const full = bits / 8U;
    for (usize i = 0; i < full; ++i) {
        if (addr[i] != address.at(i)) {
            return false;
        }
    }
    unsigned const rest = bits % 8U;
    if (rest == 0) {
        return true;
    }
    auto const mask = static_cast<u8>(all_bits << (8 - rest));
    return (addr[full] & mask) == address.at(full);
}

} // namespace styx::session
