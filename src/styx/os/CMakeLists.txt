# styx::os (feature 2 §11): the only module of the engine that makes system
# calls, so tests can substitute it to inject failures (M4). Feature 1's
# libraries predate it and keep their own few calls (getrandom, mlock).
add_library(styx_os STATIC
    epoll.cpp
    error.cpp
    eventfd.cpp
    fd.cpp
    file.cpp
    flock.cpp
    io.cpp
    memory.cpp
    poll.cpp
    reuseport_bpf.cpp
    rtnl.cpp
    sd_notify.cpp
    signals.cpp
    thread.cpp
    timerfd.cpp
    tun.cpp
    udp.cpp)
add_library(styx::os ALIAS styx_os)
styx_engine_target(styx_os)
target_include_directories(styx_os PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_os PUBLIC styx::core)
