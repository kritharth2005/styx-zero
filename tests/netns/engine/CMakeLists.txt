# Feature 2 netns tests (§13): Checks K1 (reuseport BPF steering) and K3
# (multi-queue TUN), kept as regression tests. Built with every test build so
# the sanitizer, 32-bit and lint jobs compile them; registered only with
# STYX_NETNS_TESTS, since they need root, under the ctest label "netns".
add_executable(styx_netns_engine_test
    netns_main.cpp
    steering_test.cpp
    tun_mq_test.cpp)
styx_target_defaults(styx_netns_engine_test)
target_link_libraries(styx_netns_engine_test PRIVATE styx::os GTest::gtest)

if(STYX_NETNS_TESTS)
    gtest_discover_tests(styx_netns_engine_test DISCOVERY_MODE PRE_TEST
        PROPERTIES LABELS netns)
    # A running engine (M0 behaviour on the M3 start path): needs root for
    # its namespace and TUN device.
    add_test(NAME Engine.Running
        COMMAND ${Python3_EXECUTABLE} -B -m unittest discover -s ${CMAKE_CURRENT_SOURCE_DIR}
                -p test_engine_running.py -v)
    set_tests_properties(Engine.Running PROPERTIES
        LABELS netns TIMEOUT 300
        ENVIRONMENT "STYX_ENGINE=$<TARGET_FILE:styx-engine>;STYX_ENGINE_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
endif()
