# styx::pmtu (Feature 6 §6): the per-peer path MTU automaton, a pure
# function like styx::lifecycle, built and tested without the engine.
add_library(styx_pmtu STATIC
    automaton.cpp)
add_library(styx::pmtu ALIAS styx_pmtu)
styx_engine_target(styx_pmtu)
target_include_directories(styx_pmtu PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_pmtu PUBLIC styx::core)
