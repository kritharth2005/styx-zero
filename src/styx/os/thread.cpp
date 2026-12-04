#include "styx/os/thread.hpp"

#include "styx/core/assert.hpp"
#include "styx/os/error.hpp"
#include "styx/os/inject.hpp"

#include <pthread.h>

#include <cerrno>
#include <expected>
#include <utility>

namespace styx::os {

std::expected<void, Error> set_thread_name(char const* name) noexcept
{
    // Returns the error number instead of setting errno.
    int const rc =
        injected("pthread_setname_np") ? EIO : ::pthread_setname_np(::pthread_self(), name);
    if (rc != 0) {
        return std::unexpected(Error{.call = "pthread_setname_np", .code = rc});
    }
    return {};
}

Thread::~Thread()
{
    STYX_ASSERT(!joinable_); // as std::thread: destroying a running thread is a bug
}

Thread::Thread(Thread&& other) noexcept
    : id_(other.id_)
    , joinable_(std::exchange(other.joinable_, false))
{
}

Thread& Thread::operator=(Thread&& other) noexcept
{
    STYX_ASSERT(!joinable_);
    id_ = other.id_;
    joinable_ = std::exchange(other.joinable_, false);
    return *this;
}

std::expected<Thread, Error> Thread::start_raw(Entry entry, void* arg) noexcept
{
    Thread t;
    // Returns the error number instead of setting errno.
    int const rc = injected("pthread_create") ? EIO : ::pthread_create(&t.id_, nullptr, entry, arg);
    if (rc != 0) {
        return std::unexpected(Error{.call = "pthread_create", .code = rc});
    }
    t.joinable_ = true;
    return t;
}

void Thread::join() noexcept
{
    STYX_ASSERT(joinable_);
    STYX_ASSERT(::pthread_join(id_, nullptr) == 0);
    joinable_ = false;
}

} // namespace styx::os
