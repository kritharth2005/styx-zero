# styx::lifecycle (feature 3 §1, §4): the per-peer lifecycle automaton, a
# pure function with no engine, thread, clock or socket in it. It depends
# only on Feature 1's protocol constants and core types (§12), and builds
# and tests without the engine.
add_library(styx_lifecycle STATIC
    automaton.cpp)
add_library(styx::lifecycle ALIAS styx_lifecycle)
styx_engine_target(styx_lifecycle)
target_include_directories(styx_lifecycle PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_lifecycle PUBLIC styx::core)
