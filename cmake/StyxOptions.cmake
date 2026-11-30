option(STYX_BUILD_TESTS "Build the GoogleTest suites" ON)
option(STYX_NETNS_TESTS "Build and register the netns interop tests (need root, Go, wg, ip, tc)" OFF)
option(STYX_FUZZ "Build libFuzzer targets (Clang only; implies ASan + UBSan)" OFF)

set(STYX_SANITIZE "" CACHE STRING
    "Sanitizers for every target, vendored code included: '', 'address;undefined' or 'thread'")
set_property(CACHE STYX_SANITIZE PROPERTY STRINGS "" "address;undefined" "thread")

if(STYX_FUZZ)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "STYX_FUZZ needs Clang (libFuzzer); compiler is ${CMAKE_CXX_COMPILER_ID}.")
    endif()
    if(NOT STYX_SANITIZE STREQUAL "address;undefined")
        message(FATAL_ERROR "STYX_FUZZ requires STYX_SANITIZE=address;undefined.")
    endif()
endif()
