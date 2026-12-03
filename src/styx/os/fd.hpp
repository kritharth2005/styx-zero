#pragma once

// A file descriptor, closed exactly once on destruction (RAII).

#include <utility>

namespace styx::os {

class Fd {
public:
    Fd() noexcept = default;
    explicit Fd(int fd) noexcept
        : fd_(fd)
    {
    }
    ~Fd() { reset(); }

    Fd(Fd const&) = delete;
    Fd& operator=(Fd const&) = delete;
    Fd(Fd&& other) noexcept
        : fd_(std::exchange(other.fd_, -1))
    {
    }
    Fd& operator=(Fd&& other) noexcept
    {
        if (this != &other) {
            reset();
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

    // Closes the descriptor now. close(2) errors are ignored: the
    // descriptor is released whatever close returns (Linux semantics), and
    // retrying would close a descriptor another thread may have reused.
    void reset() noexcept;

private:
    int fd_ = -1;
};

} // namespace styx::os
