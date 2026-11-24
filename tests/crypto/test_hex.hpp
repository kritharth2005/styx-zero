#pragma once

// Test helpers: hex decoding for known-answer tests. Test code only.

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"

#include <algorithm>
#include <array>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace styx::test {

inline std::vector<u8> hex(std::string_view s)
{
    auto nibble = [](char c) -> u8 {
        if (c >= '0' && c <= '9') {
            return static_cast<u8>(c - '0');
        }
        if (c >= 'a' && c <= 'f') {
            return static_cast<u8>(c - 'a' + 10);
        }
        if (c >= 'A' && c <= 'F') {
            return static_cast<u8>(c - 'A' + 10);
        }
        throw std::invalid_argument("bad hex digit");
    };
    std::vector<u8> out;
    std::string_view const digits = s;
    if (digits.size() % 2 != 0) {
        throw std::invalid_argument("odd hex length");
    }
    out.reserve(digits.size() / 2);
    for (usize i = 0; i < digits.size(); i += 2) {
        out.push_back(static_cast<u8>((nibble(digits[i]) << 4U) | nibble(digits[i + 1])));
    }
    return out;
}

template <usize N>
std::array<u8, N> hex_array(std::string_view s)
{
    auto v = hex(s);
    if (v.size() != N) {
        throw std::invalid_argument("hex length does not match the array size");
    }
    std::array<u8, N> out{};
    std::ranges::copy(v, out.begin());
    return out;
}

inline crypto::SecretKey32 hex_key(std::string_view s)
{
    auto bytes = hex_array<32>(s);
    return crypto::SecretKey32{std::span<u8 const, 32>{bytes}};
}

template <typename A, typename B>
std::vector<u8> bytes_of(A const& a, B const& b)
{
    std::vector<u8> out(a.begin(), a.end());
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

} // namespace styx::test
