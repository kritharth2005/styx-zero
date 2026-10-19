include(GoogleTest)

# One executable per module, registered test by test with CTest.
function(styx_add_test_executable name)
    add_executable(${name} ${ARGN})
    styx_target_defaults(${name})
    target_link_libraries(${name} PRIVATE GTest::gtest_main)
    # PRE_TEST: list tests when ctest runs, not at build time, so building
    # never executes a freshly linked binary.
    gtest_discover_tests(${name} DISCOVERY_MODE PRE_TEST)
endfunction()

styx_add_test_executable(styx_core_test
    core/assert_test.cpp
    core/assert_ndebug_test.cpp
    core/types_test.cpp)
target_link_libraries(styx_core_test PRIVATE styx::core)
set_source_files_properties(core/assert_ndebug_test.cpp
    PROPERTIES COMPILE_DEFINITIONS NDEBUG)

styx_add_test_executable(styx_crypto_test
    crypto/hacl_vendored_test.cpp)
target_link_libraries(styx_crypto_test PRIVATE styx::hacl)
