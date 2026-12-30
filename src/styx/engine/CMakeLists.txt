# styx::engine (feature 2): the engine's start path and, from M1 on, its
# threads. Linked by the styx-engine program and by the test-only
# styx-engine-testhooks program (tests/engine-testhooks/).
add_library(styx_engine STATIC
    args.cpp
    control.cpp
    engine.cpp
    handshake_thread.cpp
    lifecycle_driver.cpp
    path_driver.cpp
    interim_config.cpp
    liveness.cpp
    log.cpp
    peers.cpp
    shared.cpp
    startup.cpp
    worker.cpp)
add_library(styx::engine ALIAS styx_engine)
styx_engine_target(styx_engine)
target_include_directories(styx_engine PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_engine PUBLIC styx::pmtu styx::lifecycle styx::rt styx::os styx::io styx::session styx::crypto styx::core)
target_compile_definitions(styx_engine PRIVATE STYX_VERSION="${PROJECT_VERSION}")
