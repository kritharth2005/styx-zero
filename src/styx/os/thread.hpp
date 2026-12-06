#pragma once

// Threads (feature 2 §1). Every thread is named, so `top -H`, core files
// and the liveness messages say which thread is which. Threads are made
// with pthread_create rather than std::thread: under -fno-exceptions a
// std::thread that cannot start aborts the process, and a startup failure
// must instead exit 1 with a message naming the step (§8.1, M4).

#include "styx/os/error.hpp"

#include <pthread.h>

#include <cerrno>
#include <expected>
#include <memory>
#include <new>
#include <utility>

namespace styx::os {

// Names the calling thread. Linux limits a name to 15 characters.
[[nodiscard]] std::expected<void, Error> set_thread_name(char const* name) noexcept;

// A joinable thread. It must be joined before it is destroyed.
class Thread {
public:
    Thread() noexcept = default;
    ~Thread();
    Thread(Thread&& other) noexcept;
    Thread& operator=(Thread&& other) noexcept;
    Thread(Thread const&) = delete;
    Thread& operator=(Thread const&) = delete;

    // Runs `f()` on a new thread. The closure is moved to the heap for the
    // hand-over and freed by the new thread before `f` runs, so only startup
    // code allocates here.
    template <typename F>
    [[nodiscard]] static std::expected<Thread, Error> start(F f) noexcept
    {
        auto box = std::unique_ptr<F>(new (std::nothrow) F(std::move(f)));
        if (!box) {
            return std::unexpected(Error{.call = "pthread_create", .code = ENOMEM});
        }
        auto r = start_raw(&trampoline<F>, box.get());
        if (r) {
            (void)box.release(); // the new thread owns it
        }
        return r;
    }

    void join() noexcept;
    [[nodiscard]] bool joinable() const noexcept { return joinable_; }

private:
    using Entry = void* (*)(void*);
    [[nodiscard]] static std::expected<Thread, Error> start_raw(Entry entry, void* arg) noexcept;

    template <typename F>
    static void* trampoline(void* arg) noexcept
    {
        F f = [arg] {
            std::unique_ptr<F> const box(static_cast<F*>(arg));
            return std::move(*box);
        }();
        f();
        return nullptr;
    }

    pthread_t id_{};
    bool joinable_ = false;
};

} // namespace styx::os
