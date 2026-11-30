# Decision 0016: the netns test hooks (the ephemeral-injection flag of
# tests/netns/peer.cpp) are confined to tests/netns/. No production source
# and no CMake file outside tests/ may name them, so no later production
# binary (styx, styx-engine) can be built with them.
# cmake -D SRC=<repository root> -P check_hooks_confined.cmake
if(NOT SRC)
    message(FATAL_ERROR "SRC not set")
endif()
set(pattern "STYX_NETNS_TEST_HOOKS|test-ephemeral|test_ephemeral|fix_next_ephemeral")
# Production: everything under src/ (code and its CMakeLists), the build
# logic in cmake/, and the top-level CMake files. GLOB_RECURSE applies to
# every pattern, so the top-level files get a plain GLOB.
file(GLOB_RECURSE files LIST_DIRECTORIES false ${SRC}/src/* ${SRC}/cmake/*)
file(GLOB top LIST_DIRECTORIES false ${SRC}/CMakeLists.txt ${SRC}/CMakePresets.json)
list(APPEND files ${top})
set(bad "")
foreach(f IN LISTS files)
    file(STRINGS ${f} hits REGEX "${pattern}")
    if(hits)
        list(APPEND bad "${f}")
    endif()
endforeach()
if(bad)
    message(FATAL_ERROR "netns test hooks named outside tests/: ${bad}")
endif()
list(LENGTH files n)
message(STATUS "no test hook named in ${n} production and build files")
