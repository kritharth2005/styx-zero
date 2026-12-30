include(GoogleTest)

# One executable per module, registered test by test with CTest.
function(styx_add_test_executable name)
    add_executable(${name} ${ARGN})
    styx_target_defaults(${name})
    target_link_libraries(${name} PRIVATE GTest::gtest_main)
    # PRE_TEST: list tests when ctest runs, not at build time, so building
    # never executes a freshly linked binary.
    if(STYX_SANITIZER_TEST_ENV)
        gtest_discover_tests(${name} DISCOVERY_MODE PRE_TEST
            PROPERTIES ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
    else()
        gtest_discover_tests(${name} DISCOVERY_MODE PRE_TEST)
    endif()
endfunction()

styx_add_test_executable(styx_core_test
    core/assert_test.cpp
    core/assert_ndebug_test.cpp
    core/types_test.cpp)
target_link_libraries(styx_core_test PRIVATE styx::core)
set_source_files_properties(core/assert_ndebug_test.cpp
    PROPERTIES COMPILE_DEFINITIONS NDEBUG)

styx_add_test_executable(styx_crypto_test
    crypto/hacl_vendored_test.cpp
    crypto/aead_test.cpp
    crypto/blake2s_test.cpp
    crypto/ct_test.cpp
    crypto/dispatch_test.cpp
    crypto/kdf_test.cpp
    crypto/locked_array_test.cpp
    crypto/locked_memory_test.cpp
    crypto/secret_slab_test.cpp
    crypto/secret_test.cpp
    crypto/x25519_test.cpp
    crypto/xaead_test.cpp)
target_link_libraries(styx_crypto_test PRIVATE styx::crypto styx::hacl)
# Golden vectors rendered as C++ by tools/refimpl/gen_vectors.py. SYSTEM:
# generated, so its long lines are not first-party code to lint.
target_include_directories(styx_crypto_test SYSTEM PRIVATE
    "${PROJECT_SOURCE_DIR}/tests/vectors/generated")

styx_add_test_executable(styx_session_test
    session/allowed_ips_test.cpp
    session/cookie_test.cpp
    session/handshake_vectors_test.cpp
    session/index_table_test.cpp
    session/memlock_test.cpp
    session/pipeline_test.cpp
    session/install_gate_test.cpp
    session/prefix_trie_test.cpp
    session/rate_limiter_test.cpp
    session/runtime_peers_test.cpp
    session/reconnect_test.cpp
    session/replay_test.cpp
    session/sessions_test.cpp
    session/tai64n_test.cpp
    session/urcu_vendored_test.cpp
    session/zeroize_test.cpp)
target_link_libraries(styx_session_test PRIVATE styx::session styx::urcu_memb)
target_include_directories(styx_session_test SYSTEM PRIVATE
    "${PROJECT_SOURCE_DIR}/tests/vectors/generated")

if(STYX_SANITIZE MATCHES "undefined")
    # Proves the liburcu UBSan exemption stays narrow (decision 0002): an
    # alignment report outside the suppressed functions must still halt.
    add_executable(ubsan_gate_canary sanitizers/ubsan_gate_canary.c)
    target_compile_options(ubsan_gate_canary PRIVATE ${STYX_WARNING_FLAGS} ${STYX_URCU_UBSAN_RECOVER})
    # A script judges the run because the halt is an abort() signal under
    # Clang (abort_on_error=1), which ctest counts as a failure regardless
    # of PASS_REGULAR_EXPRESSION.
    add_test(NAME UbsanGate.UnlistedAlignmentReportHalts
        COMMAND ${CMAKE_COMMAND} -D CANARY=$<TARGET_FILE:ubsan_gate_canary>
                -P ${CMAKE_CURRENT_SOURCE_DIR}/sanitizers/run_canary.cmake)
    set_tests_properties(UbsanGate.UnlistedAlignmentReportHalts PROPERTIES
        ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
endif()

# Feature 2: the engine's system-call layer.
styx_add_test_executable(styx_os_test
    os/clock_test.cpp
    os/eventfd_test.cpp
    os/fd_test.cpp
    os/flock_test.cpp
    os/memory_test.cpp
    os/sd_notify_test.cpp
    os/signals_test.cpp
    os/rtnl_test.cpp
    os/timerfd_test.cpp
    os/udp_test.cpp)
target_link_libraries(styx_os_test PRIVATE styx::os styx::proto)

# Feature 2 M1 and M2: rings, doorbells, seqlock, buffer pool, timer wheel.
# The stress tests are the M1 gate under TSan (4 producers, 10^7 items; no
# torn endpoint read); the wheel's model and jump tests are the M2 gate.
# Feature 3: the lifecycle automaton, with no engine (§11.1).
styx_add_test_executable(styx_lifecycle_test
    lifecycle/conformance_test.cpp
    lifecycle/explorer_test.cpp
    lifecycle/table_test.cpp
    lifecycle/property_test.cpp)
target_link_libraries(styx_lifecycle_test PRIVATE styx::lifecycle)
# The differential test (§11.1): the C++ writes randomized traces, the
# Python reference model (written from the document only) replays them and
# must produce the same actions and deadlines at every step.
find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
add_executable(styx_lifecycle_trace_dump lifecycle/trace_dump.cpp)
styx_target_defaults(styx_lifecycle_trace_dump)
target_link_libraries(styx_lifecycle_trace_dump PRIVATE styx::lifecycle)
add_test(NAME LifecycleDifferential
    COMMAND sh -c "$<TARGET_FILE:styx_lifecycle_trace_dump> 1 300 lifecycle-traces.txt && ${Python3_EXECUTABLE} -B ${PROJECT_SOURCE_DIR}/tools/lifecycle-model/replay.py lifecycle-traces.txt"
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})

# Feature 6 §9: the path MTU automaton, scripted and on simulated paths, and
# its differential test against tools/pmtu-model.
styx_add_test_executable(styx_pmtu_test pmtu/automaton_test.cpp pmtu/vectors_test.cpp)
target_link_libraries(styx_pmtu_test PRIVATE styx::pmtu styx::io)
target_include_directories(styx_pmtu_test SYSTEM PRIVATE "${PROJECT_SOURCE_DIR}/tests/vectors/pmtu/generated")
add_test(NAME PmtuModel.VectorFreshness
    COMMAND ${Python3_EXECUTABLE} -B ${PROJECT_SOURCE_DIR}/tools/pmtu-model/gen_vectors.py --check)
add_executable(styx_pmtu_trace_dump pmtu/trace_dump.cpp)
styx_target_defaults(styx_pmtu_trace_dump)
target_link_libraries(styx_pmtu_trace_dump PRIVATE styx::pmtu)
add_test(NAME PmtuDifferential
    COMMAND sh -c "$<TARGET_FILE:styx_pmtu_trace_dump> 1 2000 pmtu-traces.txt && ${Python3_EXECUTABLE} -B ${PROJECT_SOURCE_DIR}/tools/pmtu-model/replay.py pmtu-traces.txt"
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})

# §11.1's full runs, 10^6 randomized traces and the explorer at depth 40
# (decision 0034 Part E). Release: both carry the label "slow" (left out by
# the test presets) and run by hand with
# `ctest --test-dir build/release -L '^slow$'`; the release preset runs 10^5
# traces and depth 30 instead. Fuzz (ASan and UBSan): on every push the
# fuzz job's slow step (ctest --preset fuzz-slow) runs 10^5 traces and depth
# 40; the 10^6 traces, about 41 minutes under ASan, carry the label
# "nightly" instead and run in the nightly workflow (ctest --preset
# fuzz-nightly). Every other run does 2,000 traces and depth 12.
function(styx_lifecycle_run name filter var value)
    add_test(NAME ${name} COMMAND styx_lifecycle_test --gtest_filter=${filter})
    set_tests_properties(${name} PROPERTIES ENVIRONMENT ${var}=${value} ${ARGN})
    if(STYX_SANITIZER_TEST_ENV)
        set_tests_properties(${name} PROPERTIES
            ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
    endif()
endfunction()
if(CMAKE_BUILD_TYPE STREQUAL "Release" AND STYX_SANITIZE STREQUAL "")
    styx_lifecycle_run(LifecycleProperties.Traces100k LifecycleProperties.*
        STYX_LIFECYCLE_TRACES 100000 TIMEOUT 600)
    styx_lifecycle_run(LifecycleExplorer.Depth30 LifecycleExplorer.*
        STYX_LIFECYCLE_EXPLORE_DEPTH 30 TIMEOUT 600)
    styx_lifecycle_run(LifecycleProperties.MillionTraces LifecycleProperties.*
        STYX_LIFECYCLE_TRACES 1000000 TIMEOUT 3600 LABELS slow)
    styx_lifecycle_run(LifecycleExplorer.Depth40 LifecycleExplorer.*
        STYX_LIFECYCLE_EXPLORE_DEPTH 40 TIMEOUT 3600 LABELS slow)
endif()
if(STYX_FUZZ)
    styx_lifecycle_run(LifecycleProperties.Traces100k LifecycleProperties.*
        STYX_LIFECYCLE_TRACES 100000 TIMEOUT 1800 LABELS slow)
    styx_lifecycle_run(LifecycleExplorer.Depth40 LifecycleExplorer.*
        STYX_LIFECYCLE_EXPLORE_DEPTH 40 TIMEOUT 1800 LABELS slow)
    styx_lifecycle_run(LifecycleProperties.MillionTraces LifecycleProperties.*
        STYX_LIFECYCLE_TRACES 1000000 TIMEOUT 7200 LABELS nightly)
endif()

styx_add_test_executable(styx_rt_test
    rt/buffer_pool_test.cpp
    rt/mpsc_ring_test.cpp
    rt/seqlock_test.cpp
    rt/spsc_ring_test.cpp
    rt/timer_wheel_test.cpp)
target_link_libraries(styx_rt_test PRIVATE styx::rt)
# The M2 jump test's 10 ms limit holds in the release preset only (Release,
# no sanitizer); elsewhere it checks the result without timing it.
if(CMAKE_BUILD_TYPE STREQUAL "Release" AND STYX_SANITIZE STREQUAL "")
    set_source_files_properties(rt/timer_wheel_test.cpp
        PROPERTIES COMPILE_DEFINITIONS STYX_TIMING_GATE=1)
endif()

# Feature 4: the data path's pure kernels (§11.1), no sockets.
styx_add_test_executable(styx_io_test
    io/csum_test.cpp
    io/headers_test.cpp
    io/segmenter_test.cpp
    io/coalescer_test.cpp
    io/vectors_test.cpp)
target_link_libraries(styx_io_test PRIVATE styx::io)
# Vectors rendered as C++ by tools/io-model/gen_io_vectors.py.
target_include_directories(styx_io_test SYSTEM PRIVATE
    "${PROJECT_SOURCE_DIR}/tests/vectors/io/generated")

# Feature 2: the engine's start path. Argument parsing in-process; the
# program itself (lock, READY=1, signals, restart after SIGKILL) as a
# process, with $RUNTIME_DIRECTORY pointing at a private directory so no
# root is needed.
styx_add_test_executable(styx_engine_test
    engine/args_test.cpp
    engine/config_test.cpp
    engine/inflight_table_test.cpp
    engine/lifecycle_driver_test.cpp
    engine/path_driver_test.cpp
    engine/liveness_test.cpp
    engine/shared_test.cpp
    engine/systemd_unit_test.cpp
    engine/wake_test.cpp
    engine/ws_deque_test.cpp)
target_link_libraries(styx_engine_test PRIVATE styx::engine styx::testing)
target_compile_definitions(styx_engine_test PRIVATE STYX_SOURCE_DIR="${PROJECT_SOURCE_DIR}")

# Feature 1 M1: the Python reference implementation's tests (including the
# XChaCha draft vectors, K2) and a check that tests/vectors/ matches what
# tools/refimpl/gen_vectors.py produces. Python 3 with the `cryptography`
# package is required (docs/ENGINEERING.md, Dependencies); configure fails without it
# rather than leaving the golden-vector gate untested.
find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
execute_process(COMMAND ${Python3_EXECUTABLE} -c "import cryptography"
    RESULT_VARIABLE styx_have_py_cryptography OUTPUT_QUIET ERROR_QUIET)
if(NOT styx_have_py_cryptography EQUAL 0)
    message(FATAL_ERROR "The golden-vector tests need the Python 3 package 'cryptography' "
        "for ${Python3_EXECUTABLE} (Ubuntu: apt install python3-cryptography).")
endif()
add_test(NAME Refimpl.TestsAndVectorFreshness
    COMMAND ${Python3_EXECUTABLE} -B -m unittest discover -s ${PROJECT_SOURCE_DIR}/tools/refimpl)

# Feature 4 §11: the segmenter and coalescer reference model's tests and a
# check that tests/vectors/io/ matches what tools/io-model/gen_io_vectors.py
# produces (standard library only).
add_test(NAME IoModel.TestsAndVectorFreshness
    COMMAND ${Python3_EXECUTABLE} -B -m unittest discover -s ${PROJECT_SOURCE_DIR}/tools/io-model)

styx_add_test_executable(styx_proto_test
    proto/messages_test.cpp)
target_link_libraries(styx_proto_test PRIVATE styx::proto)
target_include_directories(styx_proto_test SYSTEM PRIVATE
    "${PROJECT_SOURCE_DIR}/tests/vectors/generated")

# The checked-in validators were generated from the checked-in Wire.3d.
add_test(NAME Proto.GeneratedValidatorsMatchWire3d
    COMMAND ${CMAKE_COMMAND} -D SRC=${PROJECT_SOURCE_DIR}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/proto/check_manifest.cmake)

# Decision 0016: no production code may reference the netns test hooks
# (the ephemeral-injection flag), so no later binary (styx, styx-engine) can
# pick them up.
add_test(NAME NetnsPeer.TestHooksOnlyInTests
    COMMAND ${CMAKE_COMMAND} -D SRC=${PROJECT_SOURCE_DIR}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/netns/check_hooks_confined.cmake)

# Decision 0017: the rekey scenario's loss verdict (tests/netns/
# rekey_window.py) is tested without root, in every preset.
add_test(NAME NetnsTools.RekeyWindow
    COMMAND ${Python3_EXECUTABLE} -B -m unittest discover -s ${CMAKE_CURRENT_SOURCE_DIR}/netns
            -p test_rekey_window.py)

add_test(NAME Engine.Process
    COMMAND ${Python3_EXECUTABLE} -B -m unittest discover -s ${CMAKE_CURRENT_SOURCE_DIR}/engine
            -p test_engine_process.py -v)
set_tests_properties(Engine.Process PROPERTIES
    ENVIRONMENT "STYX_ENGINE=$<TARGET_FILE:styx-engine>"
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")

# Feature 2 §10: test-only engine parts. styx_testing (DeterministicRandom)
# and, with STYX_NETNS_TEST_HOOKS, the styx-engine-testhooks program.
add_subdirectory(testing)
add_subdirectory(engine-testhooks)
add_subdirectory(release)

# Feature 3 §11.2: epoch cancellation, against the fault-point copy of the
# engine, which every non-Release build has (engine-testhooks/).
if(TARGET styx_engine_faults)
    styx_add_test_executable(styx_engine_faults_test engine/epoch_cancel_test.cpp)
    target_link_libraries(styx_engine_faults_test PRIVATE styx_engine_faults)
    # Feature 5 E1: the null AEAD exists only in the fault-point copy of styx::session.
    styx_add_test_executable(styx_session_faults_test session/null_aead_test.cpp)
    target_link_libraries(styx_session_faults_test PRIVATE styx_session_faults styx::urcu_memb)
endif()

# Feature 1 M5: netns interop tools; the tests themselves only with
# STYX_NETNS_TESTS (need root; label "netns"; `netns` presets).
add_subdirectory(netns)
