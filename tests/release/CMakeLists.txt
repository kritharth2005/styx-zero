# Feature 2 §10: the release audit (CF-1, CF-2, CF-3). Every check carries
# the ctest label `release-audit`. They run in every preset; CI's
# release-audit job runs them against the release build. Decision 0019.

find_program(STYX_STRINGS strings REQUIRED) # binutils
if(NOT CMAKE_NM)
    message(FATAL_ERROR "the release audit needs nm (binutils)")
endif()

foreach(tool seccomp_exec seccomp_probe)
    add_executable(styx_${tool} ${tool}.cpp)
    styx_target_defaults(styx_${tool})
endforeach()
add_executable(styx_denylist_fixture denylist_fixture.cpp)
styx_target_defaults(styx_denylist_fixture)

set(_denylist ${CMAKE_CURRENT_SOURCE_DIR}/hook-denylist.txt)

# CF-1: the release engine refuses --test-ephemeral before it opens any
# socket or TUN device. A seccomp filter kills it if it tries.
add_test(NAME ReleaseAudit.RejectsTestEphemeral
    COMMAND ${CMAKE_COMMAND} -D EXEC=$<TARGET_FILE:styx_seccomp_exec> -D MODE=rejects_hook
            -D ENGINE=$<TARGET_FILE:styx-engine> -P ${CMAKE_CURRENT_SOURCE_DIR}/check_seccomp.cmake)
# Controls: the filter kills each forbidden call, and only those.
foreach(what socket socketpair io_uring tunsetiff tunsetqueue none)
    add_test(NAME ReleaseAudit.SeccompControl.${what}
        COMMAND ${CMAKE_COMMAND} -D EXEC=$<TARGET_FILE:styx_seccomp_exec> -D MODE=kills
                -D PROBE=$<TARGET_FILE:styx_seccomp_probe> -D WHAT=${what}
                -P ${CMAKE_CURRENT_SOURCE_DIR}/check_seccomp.cmake)
endforeach()

# CF-2 (and the CF-3 symbol check): no denylisted name in the binary.
add_test(NAME ReleaseAudit.NoHookNamesInEngine
    COMMAND ${CMAKE_COMMAND} -D BIN=$<TARGET_FILE:styx-engine> -D DENYLIST=${_denylist}
            -D STRINGS=${STYX_STRINGS} -D NM=${CMAKE_NM} -D EXPECT=absent
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_denylist.cmake)
# Control: the same scan finds every entry in a binary that has them all.
add_test(NAME ReleaseAudit.DenylistFindsFixture
    COMMAND ${CMAKE_COMMAND} -D BIN=$<TARGET_FILE:styx_denylist_fixture> -D DENYLIST=${_denylist}
            -D STRINGS=${STYX_STRINGS} -D NM=${CMAKE_NM} -D EXPECT=present
            -P ${CMAKE_CURRENT_SOURCE_DIR}/check_denylist.cmake)

set(_audit_tests ReleaseAudit.RejectsTestEphemeral ReleaseAudit.NoHookNamesInEngine
    ReleaseAudit.DenylistFindsFixture)
foreach(what socket socketpair io_uring tunsetiff tunsetqueue none)
    list(APPEND _audit_tests ReleaseAudit.SeccompControl.${what})
endforeach()
set_tests_properties(${_audit_tests} PROPERTIES LABELS release-audit)
set_tests_properties(ReleaseAudit.RejectsTestEphemeral PROPERTIES
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")

# CF-3: engine::Random is SystemRandom (compile-time; the test records it).
add_executable(styx_release_audit_test random_alias_test.cpp)
styx_target_defaults(styx_release_audit_test)
target_link_libraries(styx_release_audit_test PRIVATE styx::engine GTest::gtest_main)
gtest_discover_tests(styx_release_audit_test DISCOVERY_MODE PRE_TEST
    PROPERTIES LABELS release-audit ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
