# styx-engine-testhooks (feature 2 A5, §10): the engine with test hooks.
# Lives under tests/, not src/ as §11 lays out, so that decision 0016's
# guard (NetnsPeer.TestHooksOnlyInTests: no file under src/, cmake/ or the
# top-level CMake files names a hook) stays unchanged. Decision 0019.
#
# On by default exactly when the netns tests are (the `netns` preset), so no
# preset has to name the option.
if(STYX_NETNS_TESTS)
    set(_hooks_default ON)
else()
    set(_hooks_default OFF)
endif()
option(STYX_NETNS_TEST_HOOKS
    "Build styx-engine-testhooks, the engine with test hooks (never in a Release build)"
    ${_hooks_default})
if(NOT STYX_NETNS_TEST_HOOKS)
    return()
endif()

# The release build never contains hooks: refuse the combination outright,
# so not even an explicit -D can produce it.
if(CMAKE_BUILD_TYPE MATCHES "^(Release|MinSizeRel)$")
    message(FATAL_ERROR "STYX_NETNS_TEST_HOOKS builds styx-engine-testhooks; "
        "it is not allowed in a ${CMAKE_BUILD_TYPE} build (CLAUDE.md invariant 11).")
endif()

add_library(styx_test_hooks STATIC hooks.cpp)
styx_target_defaults(styx_test_hooks)
target_link_libraries(styx_test_hooks PUBLIC styx::session styx::crypto)

add_executable(styx-engine-testhooks main.cpp)
styx_target_defaults(styx-engine-testhooks)
target_link_libraries(styx-engine-testhooks PRIVATE styx_test_hooks styx::engine)

# The hook program accepts the option styx-engine refuses (the release-audit
# tests check the refusal); and it is still the engine: same usage, same
# exit codes. No root needed; labelled netns because only the `netns`
# preset (and the hooks-on lint build) builds it.
add_test(NAME EngineTesthooks.AcceptsTestEphemeral
    COMMAND ${CMAKE_COMMAND} -D BIN=$<TARGET_FILE:styx-engine-testhooks>
            -D WORK=${CMAKE_CURRENT_BINARY_DIR}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_testhooks.cmake)
set_tests_properties(EngineTesthooks.AcceptsTestEphemeral PROPERTIES LABELS netns)
