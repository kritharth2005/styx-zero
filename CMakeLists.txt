cmake_minimum_required(VERSION 3.28)

project(styx
    VERSION 0.0.0
    DESCRIPTION "Styx VPN"
    LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL AND CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
    message(FATAL_ERROR "In-source builds are not supported; use a preset (cmake --preset debug).")
endif()

list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")

# Before any configure-time compile check, so checks run in C++23 mode.
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# No C++20 modules are used; skip the per-TU dependency scan they need.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(StyxToolchainCheck)
include(StyxOptions)
include(StyxSanitizers)
include(StyxTargets)
include(StyxRelease)
include(StyxLiburcu)
include(StyxEngineGuards)

add_subdirectory(src/styx/core)
add_subdirectory(src/styx/crypto/generated/hacl)
add_subdirectory(src/styx/crypto)
add_subdirectory(src/styx/proto)
add_subdirectory(src/styx/session)
add_subdirectory(src/styx/lifecycle)
add_subdirectory(src/styx/pmtu)
add_subdirectory(src/styx/os)
add_subdirectory(src/styx/rt)
add_subdirectory(src/styx/io)
add_subdirectory(src/styx/engine)
add_subdirectory(src/styx-engine)
# After every directory has defined its targets.
cmake_language(DEFER DIRECTORY ${PROJECT_SOURCE_DIR} CALL styx_check_engine_links)

if(STYX_BUILD_TESTS)
    enable_testing()
    # SYSTEM: our -Werror warning set must not apply to GoogleTest's headers.
    add_subdirectory(third_party/googletest EXCLUDE_FROM_ALL SYSTEM)
    add_subdirectory(tests)
    add_subdirectory(tools/alloc-guard)
    add_subdirectory(bench)
endif()

if(STYX_FUZZ)
    add_subdirectory(fuzz)
endif()
