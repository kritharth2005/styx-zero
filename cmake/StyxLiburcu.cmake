# Builds the vendored liburcu (third_party/liburcu, an autotools release
# tarball) with its own configure script, and exposes styx::urcu_memb.
# Feature 1 §4.3 uses the urcu-memb flavour only, so only src/ and include/
# are built; doc/, tests/ and extras/ are skipped.
# Decision record: docs/decisions/0002-liburcu-vendoring.md.

include(ExternalProject)
include(CheckCSourceCompiles)
include(CheckCXXSourceCompiles)

# liburcu is configured with --enable-compiler-atomic-builtins (below), and its
# include/urcu/uatomic/builtins.h #errors unless the preprocessor reports
# every builtin it uses via __has_builtin. Check that here, in C (liburcu's
# own sources) and in the project's C++ mode (Styx code that includes urcu),
# so a broken toolchain fails at configure time rather than inside a header.
# Decision 0004.
#
# The probe must contain no backslashes: check_*_source_compiles are macros,
# which re-evaluate escapes in their arguments (policy CMP0219, warned about
# by CMake 4.x). A bracket argument does not help, since the escapes are
# re-read when the macro expands ${SOURCE}. So each builtin gets its own #if
# instead of one #if joined with line continuations.
set(_urcu_required_builtins
    __atomic_store_n __atomic_load_n __atomic_exchange_n
    __atomic_compare_exchange_n __atomic_add_fetch __atomic_sub_fetch
    __atomic_or_fetch __atomic_thread_fence __atomic_signal_fence)
function(_styx_builtins_probe out)  # ARGN: the builtins to require
    set(_src "#if defined(__has_builtin)\n")
    foreach(_b IN LISTS ARGN)
        string(APPEND _src
            "#  if !__has_builtin(${_b})\n"
            "#    error \"__has_builtin does not report ${_b}, which liburcu requires\"\n"
            "#  endif\n")
    endforeach()
    string(APPEND _src "#endif\nint main(void) { return 0; }\n")
    set(${out} "${_src}" PARENT_SCOPE)
endfunction()

_styx_builtins_probe(_urcu_builtins_probe ${_urcu_required_builtins})
check_c_source_compiles("${_urcu_builtins_probe}" STYX_C_HAS_BUILTIN_ATOMICS)
check_cxx_source_compiles("${_urcu_builtins_probe}" STYX_CXX_HAS_BUILTIN_ATOMICS)
if(NOT STYX_C_HAS_BUILTIN_ATOMICS OR NOT STYX_CXX_HAS_BUILTIN_ATOMICS)
    # Name what is missing: re-check each builtin alone, only for the failing
    # language(s). This runs only on failure, so a good toolchain still costs
    # two try_compiles.
    set(_urcu_missing "")
    set(CMAKE_REQUIRED_QUIET ON)
    foreach(_lang C CXX)
        if(STYX_${_lang}_HAS_BUILTIN_ATOMICS)
            continue()
        endif()
        set(_lang_missing "")
        foreach(_b IN LISTS _urcu_required_builtins)
            _styx_builtins_probe(_one ${_b})
            if(_lang STREQUAL "C")
                check_c_source_compiles("${_one}" STYX_C_HAS_BUILTIN${_b})
            else()
                check_cxx_source_compiles("${_one}" STYX_CXX_HAS_BUILTIN${_b})
            endif()
            if(NOT STYX_${_lang}_HAS_BUILTIN${_b})
                list(APPEND _lang_missing ${_b})
            endif()
        endforeach()
        if(_lang STREQUAL "C")
            set(_label "C")
        else()
            set(_label "C++${CMAKE_CXX_STANDARD}")
        endif()
        if(_lang_missing)
            list(JOIN _lang_missing ", " _lang_missing)
        else()
            # Every builtin passes alone, so the probe failed for another
            # reason (a broken compiler or flags).
            set(_lang_missing "none alone, so the probe failed for another reason (see CMakeFiles/CMakeConfigureLog.yaml)")
        endif()
        string(APPEND _urcu_missing "\n  ${_label}: ${_lang_missing}")
    endforeach()
    unset(CMAKE_REQUIRED_QUIET)
    message(FATAL_ERROR
        "This compiler's __has_builtin does not report __atomic builtins that "
        "liburcu's compiler-atomic-builtins mode requires. Missing:${_urcu_missing}\n"
        "Clang 17.0.1 has this bug in C++20/23 mode; Styx needs Clang 19+ "
        "(docs/decisions/0004-clang-18-floor.md, 0011-clang-19-floor.md).")
endif()

set(_urcu_src "${PROJECT_SOURCE_DIR}/third_party/liburcu")
set(_urcu_prefix "${CMAKE_BINARY_DIR}/third_party/liburcu")
set(_urcu_install "${_urcu_prefix}/install")

find_program(STYX_MAKE_PROGRAM NAMES gmake make REQUIRED)
cmake_host_system_information(RESULT _urcu_jobs QUERY NUMBER_OF_LOGICAL_CORES)

# Same compiler, target flags (-m32 on i386) and sanitizers as the rest of
# the build, so RCU code is instrumented like its callers.
string(TOUPPER "${CMAKE_BUILD_TYPE}" _urcu_cfg)
set(_urcu_san_flags ${STYX_SANITIZER_FLAGS})
if(STYX_SANITIZE MATCHES "undefined")
    # liburcu's intrusive-list and sentinel idioms trip UBSan's alignment
    # check without any misaligned load or store. Making only that check
    # recoverable, only here, lets tests/sanitizers/ubsan-liburcu.supp
    # exempt the known functions while halt_on_error=1 keeps every other
    # report fatal. Decision 0002 lists the sites.
    set(STYX_URCU_UBSAN_RECOVER -fsanitize-recover=alignment)
    list(APPEND _urcu_san_flags ${STYX_URCU_UBSAN_RECOVER})
endif()
list(JOIN _urcu_san_flags " " _urcu_san)
set(_urcu_cflags "${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_${_urcu_cfg}} ${_urcu_san}")
set(_urcu_cxxflags "${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_${_urcu_cfg}} ${_urcu_san}")
set(_urcu_ldflags "${CMAKE_EXE_LINKER_FLAGS} ${_urcu_san}")

set(_urcu_configure_args
    --prefix=${_urcu_install}
    --disable-shared
    --enable-static
    --with-pic
    # Release tarball ships configure; never try to rerun automake.
    --disable-maintainer-mode
    --disable-dependency-tracking
    # Implements uatomic with __atomic builtins. This is what makes
    # liburcu's ThreadSanitizer annotations take effect
    # (CONFIG_RCU_USE_ATOMIC_BUILTINS in include/urcu/arch/generic.h); used in
    # every preset so TSan checks the same code the release build runs.
    --enable-compiler-atomic-builtins)

if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^i[3-6]86$")
    list(APPEND _urcu_configure_args --host=i686-pc-linux-gnu)
endif()

set(_urcu_libs
    "${_urcu_install}/lib/liburcu-memb.a"
    "${_urcu_install}/lib/liburcu-common.a")

ExternalProject_Add(liburcu_build
    SOURCE_DIR "${_urcu_src}"
    PREFIX "${_urcu_prefix}"
    BINARY_DIR "${_urcu_prefix}/build"
    INSTALL_DIR "${_urcu_install}"
    CONFIGURE_COMMAND
        ${CMAKE_COMMAND} -E env
            # configure also requires a C++11 compiler. Pass ours explicitly,
            # or it falls back to whatever `g++` is on PATH: missing in a
            # minimal image, and the wrong compiler in a Clang job.
            "CC=${CMAKE_C_COMPILER}"
            "CXX=${CMAKE_CXX_COMPILER}"
            "CFLAGS=${_urcu_cflags}"
            "CXXFLAGS=${_urcu_cxxflags}"
            "LDFLAGS=${_urcu_ldflags}"
        "<SOURCE_DIR>/configure" ${_urcu_configure_args}
    BUILD_COMMAND ${STYX_MAKE_PROGRAM} -j${_urcu_jobs} -C src
    INSTALL_COMMAND
        ${STYX_MAKE_PROGRAM} -C include install
        COMMAND ${STYX_MAKE_PROGRAM} -C src install
    BUILD_BYPRODUCTS ${_urcu_libs}
    # Build output goes to the log files under ${_urcu_prefix}; failures still
    # print the log path.
    LOG_CONFIGURE ON
    LOG_BUILD ON
    LOG_INSTALL ON
    LOG_OUTPUT_ON_FAILURE ON)

# Rebuild liburcu from scratch whenever its vendored sources change (a version
# bump or a local patch). Without this, neither ExternalProject nor liburcu's
# own make (configured with --disable-dependency-tracking) notices a changed
# header, and an existing build tree keeps the old object code.
file(GLOB_RECURSE _urcu_inputs CONFIGURE_DEPENDS
    "${_urcu_src}/src/*" "${_urcu_src}/include/*")
list(APPEND _urcu_inputs "${_urcu_src}/configure")
ExternalProject_Add_Step(liburcu_build fresh_tree
    COMMENT "liburcu sources changed: starting from an empty build tree"
    COMMAND ${CMAKE_COMMAND} -E rm -rf <BINARY_DIR> <INSTALL_DIR>/lib
    COMMAND ${CMAKE_COMMAND} -E make_directory <BINARY_DIR>
    DEPENDEES patch
    DEPENDERS configure
    DEPENDS ${_urcu_inputs})

# Imported targets need their include directory to exist at configure time.
file(MAKE_DIRECTORY "${_urcu_install}/include")

find_package(Threads REQUIRED)

add_library(styx_urcu_memb INTERFACE)
add_library(styx::urcu_memb ALIAS styx_urcu_memb)
add_dependencies(styx_urcu_memb liburcu_build)
# SYSTEM: liburcu's headers are not ours to make -Wconversion clean.
target_include_directories(styx_urcu_memb SYSTEM INTERFACE "${_urcu_install}/include")
target_link_libraries(styx_urcu_memb INTERFACE ${_urcu_libs} Threads::Threads)
