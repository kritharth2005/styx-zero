# Decision 0016: in a build without STYX_NETNS_TESTS (every preset but
# `netns`, release included), styx_netns_peer must not know --test-ephemeral:
# it rejects the flag as unknown, and the string is nowhere in the binary.
# cmake -D PEER=<path to styx_netns_peer> -P check_no_test_hooks.cmake
if(NOT PEER)
    message(FATAL_ERROR "PEER not set")
endif()
execute_process(COMMAND ${PEER} --test-ephemeral /nonexistent --tun x
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
if(NOT rc EQUAL 2 OR NOT err MATCHES "unknown option --test-ephemeral")
    message(FATAL_ERROR "styx_netns_peer accepted --test-ephemeral (exit ${rc}): ${err}")
endif()
file(STRINGS ${PEER} hits REGEX "test-ephemeral|fix_next_ephemeral|TestRandom")
if(hits)
    message(FATAL_ERROR "the test hook is compiled into ${PEER}: ${hits}")
endif()
message(STATUS "--test-ephemeral rejected (exit 2) and absent from ${PEER}")
