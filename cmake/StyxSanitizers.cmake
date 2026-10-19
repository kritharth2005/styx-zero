# Sanitizer flags are applied directory-wide, before any target is created,
# so vendored C code (HACL*, liburcu, GoogleTest) is instrumented the same
# way as ours. Mixing instrumented and uninstrumented code hides bugs in ASan
# and produces false reports in TSan.
#
# STYX_SANITIZER_FLAGS is also read by third_party/liburcu, which builds
# outside CMake and needs the flags passed explicitly.

set(STYX_SANITIZER_FLAGS "")

if(STYX_SANITIZE STREQUAL "address;undefined")
    # -fno-sanitize-recover: a UBSan finding aborts, matching invariant 8.
    list(APPEND STYX_SANITIZER_FLAGS
        -fsanitize=address,undefined
        -fno-sanitize-recover=all
        -fno-omit-frame-pointer)
elseif(STYX_SANITIZE STREQUAL "thread")
    list(APPEND STYX_SANITIZER_FLAGS -fsanitize=thread -fno-omit-frame-pointer)
elseif(NOT STYX_SANITIZE STREQUAL "")
    message(FATAL_ERROR "Unsupported STYX_SANITIZE='${STYX_SANITIZE}'.")
endif()

if(STYX_FUZZ)
    # Coverage instrumentation everywhere; only fuzz executables link the
    # libFuzzer main (-fsanitize=fuzzer), see fuzz/CMakeLists.txt.
    list(APPEND STYX_SANITIZER_FLAGS -fsanitize=fuzzer-no-link)
endif()

if(STYX_SANITIZER_FLAGS)
    add_compile_options(${STYX_SANITIZER_FLAGS})
    add_link_options(${STYX_SANITIZER_FLAGS})
endif()

# Clang's sanitizer runtimes name functions in reports only through an
# external llvm-symbolizer; GCC's runtime symbolizes internally. The UBSan
# suppressions (tests/sanitizers/ubsan-liburcu.supp) match by function name,
# so without a symbolizer they match nothing and every exempted liburcu site
# fails the run. Use the llvm-symbolizer installed with this clang (same
# LLVM release), and fail at configure time if there is none. The runtimes
# look it up on PATH, so STYX_SANITIZER_TEST_ENV prepends its directory; it is
# a single entry so it survives gtest_discover_tests' argument parsing, and
# it is applied to every test (ENVIRONMENT_MODIFICATION).
set(STYX_SANITIZER_TEST_ENV "")
if(STYX_SANITIZER_FLAGS AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    file(REAL_PATH "${CMAKE_CXX_COMPILER}" _styx_clang_real)
    get_filename_component(_styx_clang_dir "${_styx_clang_real}" DIRECTORY)
    find_program(STYX_LLVM_SYMBOLIZER NAMES llvm-symbolizer
        HINTS "${_styx_clang_dir}" NO_DEFAULT_PATH)
    if(NOT STYX_LLVM_SYMBOLIZER)
        string(REGEX MATCH "^[0-9]+" _styx_clang_major "${CMAKE_CXX_COMPILER_VERSION}")
        message(FATAL_ERROR
            "Sanitizer builds with Clang need llvm-symbolizer next to the compiler "
            "(${_styx_clang_dir}); on Ubuntu install llvm-${_styx_clang_major}.")
    endif()
    get_filename_component(_styx_symbolizer_dir "${STYX_LLVM_SYMBOLIZER}" DIRECTORY)
    set(STYX_SANITIZER_TEST_ENV "PATH=path_list_prepend:${_styx_symbolizer_dir}")
endif()
