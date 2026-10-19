# libFuzzer targets (fuzz preset only). Feature 1 adds one target per parser
# and protocol entry point, starting in M2.

function(styx_add_fuzz_target name)
    add_executable(${name} ${ARGN})
    styx_target_defaults(${name})
    target_link_options(${name} PRIVATE -fsanitize=fuzzer)
endfunction()

# Proves the libFuzzer toolchain links and runs before any real target
# exists. Remove it once the first validator target lands in M2.
styx_add_fuzz_target(fuzz_toolchain_smoke toolchain_smoke.cpp)
target_link_libraries(fuzz_toolchain_smoke PRIVATE styx::core)
add_test(NAME fuzz_toolchain_smoke COMMAND fuzz_toolchain_smoke -runs=10000)
set_tests_properties(fuzz_toolchain_smoke PROPERTIES
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
