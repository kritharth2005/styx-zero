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

# The release build never contains hooks or fault points: refuse the hooks
# outright, so not even an explicit -D can produce them, and build no
# fault-point copy.
if(CMAKE_BUILD_TYPE MATCHES "^(Release|MinSizeRel)$")
    if(STYX_NETNS_TEST_HOOKS)
        message(FATAL_ERROR "STYX_NETNS_TEST_HOOKS builds styx-engine-testhooks; "
            "it is not allowed in a ${CMAKE_BUILD_TYPE} build (docs/ENGINEERING.md invariant 11).")
    endif()
    return()
endif()

# The fault-point build (feature 2 §11, M4; decision 0025): styx::os, and
# the two libraries that call into it, compiled again from the same sources
# with STYX_FAULT_POINTS=1, and styx::session for its null AEAD (Feature 5
# E1). In this copy every startup system call asks
# os::fault_point whether to fail, each worker wakeup calls
# engine::worker_fault_point and each handshake thread step calls
# engine::handshake_fault_point; faults.cpp defines them for the program,
# and the feature 3 driver tests (tests/engine/epoch_cancel_test.cpp) for
# themselves. Built in every non-Release build, for those tests;
# styx-engine links the originals, in which none exists.
function(styx_fault_point_copy target copy)
    get_target_property(dir ${target} SOURCE_DIR)
    get_target_property(sources ${target} SOURCES)
    list(TRANSFORM sources PREPEND "${dir}/")
    add_library(${copy} STATIC ${sources})
    styx_engine_target(${copy})
    target_include_directories(${copy} PUBLIC "${PROJECT_SOURCE_DIR}/src")
    foreach(prop COMPILE_DEFINITIONS INTERFACE_COMPILE_DEFINITIONS)
        get_target_property(defs ${target} ${prop})
        if(defs)
            set_property(TARGET ${copy} PROPERTY ${prop} ${defs})
        endif()
    endforeach()
    target_compile_definitions(${copy} PUBLIC STYX_FAULT_POINTS=1)
    get_target_property(links ${target} LINK_LIBRARIES)
    list(TRANSFORM links REPLACE "^styx::os$" styx_os_faults)
    list(TRANSFORM links REPLACE "^styx::rt$" styx_rt_faults)
    list(TRANSFORM links REPLACE "^styx::session$" styx_session_faults)
    target_link_libraries(${copy} PUBLIC ${links})
endfunction()
styx_fault_point_copy(styx_os styx_os_faults)
styx_fault_point_copy(styx_session styx_session_faults)
styx_fault_point_copy(styx_rt styx_rt_faults)
styx_fault_point_copy(styx_engine styx_engine_faults)

if(NOT STYX_NETNS_TEST_HOOKS)
    return()
endif()

add_library(styx_test_hooks STATIC hooks.cpp faults.cpp flow_order.cpp)
styx_target_defaults(styx_test_hooks)
target_link_libraries(styx_test_hooks PUBLIC styx_session_faults styx::crypto styx_engine_faults)

add_executable(styx-engine-testhooks main.cpp)
styx_target_defaults(styx-engine-testhooks)
target_link_libraries(styx-engine-testhooks PRIVATE styx_test_hooks styx_engine_faults)


# The hook program accepts the option styx-engine refuses (the release-audit
# tests check the refusal); and it is still the engine: same usage, same
# exit codes. No root needed; labelled netns because only the `netns`
# preset (and the hooks-on lint build) builds it.
add_test(NAME EngineTesthooks.AcceptsTestEphemeral
    COMMAND ${CMAKE_COMMAND} -D BIN=$<TARGET_FILE:styx-engine-testhooks>
            -D WORK=${CMAKE_CURRENT_BINARY_DIR}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_testhooks.cmake)
set_tests_properties(EngineTesthooks.AcceptsTestEphemeral PROPERTIES LABELS netns)
