#pragma once

// Secret key material (docs/ENGINEERING.md, Ownership; invariant 6).
//
// Secret<N> holds N bytes inline, is non-copyable, and zeroizes with a
// non-elidable zeroize (HACL*'s Lib_Memzero0_memzero0, which is
// explicit_bzero on Linux; decision 0001) when destroyed, when wiped, and
// when moved from. Copying out of bytes() is possible but is the caller's
// explicit choice.
//
// Keypairs are reclaimed through RCU and must be zeroized only after the
// grace period (§4.3); that is the keypair code's job (M4), not this
// type's. The mlocked, MADV_DONTDUMP slab of §4.3 also arrives with the
// keypairs in M4 (decision 0010).

#include "styx/core/types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>

namespace styx::crypto {

// Zeroize a buffer in a way the compiler may not remove.
void zeroize(std::span<std::byte> bytes) noexcept;

inline void zeroize(std::span<u8> bytes) noexcept
{
    zeroize(std::as_writable_bytes(bytes));
}

template <usize N>
class Secret {
public:
    static constexpr usize size = N;

    Secret() noexcept = default;

    explicit Secret(std::span<u8 const, N> bytes) noexcept
    {
        std::ranges::copy(bytes, bytes_.begin());
    }

    ~Secret() { wipe(); }

    Secret(Secret const&) = delete;
    Secret& operator=(Secret const&) = delete;

    Secret(Secret&& other) noexcept
        : bytes_(other.bytes_)
    {
        other.wipe();
    }

    Secret& operator=(Secret&& other) noexcept
    {
        if (this != &other) {
            bytes_ = other.bytes_;
            other.wipe();
        }
        return *this;
    }

    [[nodiscard]] std::span<u8 const, N> bytes() const noexcept { return bytes_; }
    [[nodiscard]] std::span<u8, N> mutable_bytes() noexcept { return bytes_; }

    void wipe() noexcept { zeroize(bytes_); }

private:
    std::array<u8, N> bytes_{};
};

using SecretKey32 = Secret<32>;

} // namespace styx::crypto
