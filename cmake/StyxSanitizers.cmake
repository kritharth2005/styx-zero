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
