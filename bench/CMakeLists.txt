# Micro-benchmarks for feature 1 §11 (decision 0015) and feature 2 §14
# (decision 0020). Built in every preset
# so they keep compiling; meaningful numbers come only from the release
# preset, run by hand:
#   build/release/bench/styx_bench --cpu 2
# ctest runs a --quick smoke pass (a few repetitions), which also checks the
# hot paths make no heap allocation, under every preset's sanitizers.
add_executable(styx_bench bench_main.cpp)
styx_target_defaults(styx_bench)
target_link_libraries(styx_bench PRIVATE styx::session styx::rt styx::lifecycle styx::io)
# Feature 3: step() is measured on inputs the lifecycle test simulation records.
target_include_directories(styx_bench PRIVATE "${PROJECT_SOURCE_DIR}/tests/lifecycle")
string(TOUPPER "${CMAKE_BUILD_TYPE}" _styx_bt)
target_compile_definitions(styx_bench PRIVATE
    STYX_BENCH_BUILD_TYPE="${CMAKE_BUILD_TYPE}"
    STYX_BENCH_FLAGS="${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_${_styx_bt}}")
add_test(NAME bench.smoke COMMAND styx_bench --quick)
set_tests_properties(bench.smoke PROPERTIES
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
