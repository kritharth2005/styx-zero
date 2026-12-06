# styx_testing (feature 2 §10, CF-3): test-only implementations of engine
# interfaces, starting with DeterministicRandom. Nothing the styx-engine
# program links may depend on it (cmake/StyxEngineGuards.cmake).
add_library(styx_testing STATIC deterministic_random.cpp)
add_library(styx::testing ALIAS styx_testing)
styx_target_defaults(styx_testing)
target_include_directories(styx_testing PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(styx_testing PUBLIC styx::session styx::crypto)

styx_add_test_executable(styx_testing_test deterministic_random_test.cpp)
target_link_libraries(styx_testing_test PRIVATE styx::testing)

# The guard must find a forbidden library in a link closure, or a pass
# proves nothing: a probe that links it through styx::engine must be caught.
add_library(styx_link_guard_probe INTERFACE)
target_link_libraries(styx_link_guard_probe INTERFACE styx::engine styx::testing)
styx_link_closure(styx_link_guard_probe _probe_closure)
if(NOT "styx_testing" IN_LIST _probe_closure)
    message(FATAL_ERROR "styx_link_closure missed styx_testing in a probe target; "
        "the styx-engine link guard would pass vacuously")
endif()
