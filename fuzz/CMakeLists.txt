# libFuzzer targets (fuzz preset only). Feature 1 adds one target per parser
# and protocol entry point (§10.5).

function(styx_add_fuzz_target name)
    add_executable(${name} ${ARGN})
    styx_target_defaults(${name})
    target_link_options(${name} PRIVATE -fsanitize=fuzzer)
endfunction()

# The message validators (M2) and the inner-packet validators (M4), one
# binary each. Each ctest run is a short
# smoke run (a few seconds); longer campaigns are run by hand, e.g.
#   build/fuzz/fuzz/fuzz_wire_data -max_total_time=3600
set(_styx_wire_targets classify initiation response cookie_reply data inner)
foreach(_name IN LISTS _styx_wire_targets)
    list(FIND _styx_wire_targets ${_name} _index)
    set(_target fuzz_wire_${_name})
    styx_add_fuzz_target(${_target} wire_fuzz.cpp)
    target_compile_definitions(${_target} PRIVATE STYX_FUZZ_WIRE=${_index})
    target_link_libraries(${_target} PRIVATE styx::proto)
    # libFuzzer writes new inputs into its first corpus directory, so that is
    # a build-tree directory; the checked-in seeds (golden messages from
    # tools/refimpl/gen_vectors.py) are only read.
    set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/corpus/${_target}")
    file(MAKE_DIRECTORY "${_corpus}")
    add_test(NAME ${_target} COMMAND ${_target} -runs=200000 -max_len=2048
             "${_corpus}" "${PROJECT_SOURCE_DIR}/tests/vectors/generated/fuzz_seeds")
    set_tests_properties(${_target} PROPERTIES
        ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
endforeach()

# The handshake (M3, §10.5): the responder pipeline, message 2 at the
# initiator, and cookie replies. Same short ctest runs; the CPU-hour
# campaigns for M3's done-when are run by hand (decision 0014).
set(_styx_hs_targets responder initiator_response cookie_reply)
foreach(_name IN LISTS _styx_hs_targets)
    list(FIND _styx_hs_targets ${_name} _index)
    set(_target fuzz_handshake_${_name})
    styx_add_fuzz_target(${_target} handshake_fuzz.cpp)
    target_compile_definitions(${_target} PRIVATE STYX_FUZZ_HS=${_index})
    target_link_libraries(${_target} PRIVATE styx::session)
    target_include_directories(${_target} SYSTEM PRIVATE "${PROJECT_SOURCE_DIR}/tests/vectors/generated")
    set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/corpus/${_target}")
    file(MAKE_DIRECTORY "${_corpus}")
    add_test(NAME ${_target} COMMAND ${_target} -runs=20000 -max_len=256
             "${_corpus}" "${PROJECT_SOURCE_DIR}/tests/vectors/generated/fuzz_seeds")
    set_tests_properties(${_target} PROPERTIES
        ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
endforeach()

# The data receive path through commit() (M4, §10.5), with an oracle for
# §1.5 and §6.1 step 12.
styx_add_fuzz_target(fuzz_data_receive data_fuzz.cpp)
target_link_libraries(fuzz_data_receive PRIVATE styx::session)
set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/corpus/fuzz_data_receive")
file(MAKE_DIRECTORY "${_corpus}")
add_test(NAME fuzz_data_receive COMMAND fuzz_data_receive -runs=20000 -max_len=1500 "${_corpus}")
set_tests_properties(fuzz_data_receive PROPERTIES
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")

# The interim config parser (feature 2 §9.1). The ctest run is a smoke run;
# M4's gate runs it for 10 CPU-minutes in CI.
styx_add_fuzz_target(fuzz_config config_fuzz.cpp)
target_link_libraries(fuzz_config PRIVATE styx::engine)
set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/corpus/fuzz_config")
file(MAKE_DIRECTORY "${_corpus}")
add_test(NAME fuzz_config COMMAND fuzz_config -runs=50000 -max_len=4096
         "${_corpus}" "${CMAKE_CURRENT_SOURCE_DIR}/seeds/config")
set_tests_properties(fuzz_config PROPERTIES
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
# M4's gate: 10 CPU-minutes (one process, -max_total_time=600). Label
# "slow": the test presets leave it out; CI's fuzz job runs it as its own
# step (decision 0025).
add_test(NAME fuzz_config_10min COMMAND fuzz_config -max_total_time=600 -max_len=4096
         -print_final_stats=1 "${_corpus}" "${CMAKE_CURRENT_SOURCE_DIR}/seeds/config")
set_tests_properties(fuzz_config_10min PROPERTIES
    LABELS slow TIMEOUT 900
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")

# The lifecycle automaton (feature 3 §11.4): step() driven from fuzzer bytes
# through the test simulation, trapping on any violation of P1 to P10.
styx_add_fuzz_target(fuzz_lifecycle_step lifecycle_fuzz.cpp)
target_link_libraries(fuzz_lifecycle_step PRIVATE styx::lifecycle)
# SYSTEM: the simulation is test code under tests/.clang-tidy, not this
# directory's rules.
target_include_directories(fuzz_lifecycle_step SYSTEM PRIVATE "${PROJECT_SOURCE_DIR}/tests/lifecycle")
set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/corpus/fuzz_lifecycle_step")
file(MAKE_DIRECTORY "${_corpus}")
add_test(NAME fuzz_lifecycle_step COMMAND fuzz_lifecycle_step -runs=200000 -max_len=512 "${_corpus}")
set_tests_properties(fuzz_lifecycle_step PROPERTIES
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")

# Feature 4 §11.3: the checksum kernels (scalar, AVX2) against each other
# and a reference.
styx_add_fuzz_target(fuzz_io_csum csum_fuzz.cpp)
target_link_libraries(fuzz_io_csum PRIVATE styx::io)
set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/corpus/fuzz_io_csum")
file(MAKE_DIRECTORY "${_corpus}")
add_test(NAME fuzz_io_csum COMMAND fuzz_io_csum -runs=200000 -max_len=4096 "${_corpus}")
set_tests_properties(fuzz_io_csum PROPERTIES
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")

# Feature 4 §11.3: the §7 validators (vnet header, inner IPv4, TCP, UDP; the
# inner IPv6 validator is fuzz_wire_inner's), the segmenter, the coalescer
# and the §8.3 link reply, one binary each, chosen by STYX_FUZZ_IO. Feature 5
# M1b adds the run parse against parse_inner (decision 0057).
set(_styx_io_targets vnet ipv4 tcp udp segment coalesce link run)
foreach(_name IN LISTS _styx_io_targets)
    list(FIND _styx_io_targets ${_name} _index)
    set(_target fuzz_io_${_name})
    styx_add_fuzz_target(${_target} io_fuzz.cpp)
    target_compile_definitions(${_target} PRIVATE STYX_FUZZ_IO=${_index})
    target_link_libraries(${_target} PRIVATE styx::io)
    set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/corpus/${_target}")
    file(MAKE_DIRECTORY "${_corpus}")
    # Seeds come from the reference model's vectors
    # (tools/io-model/gen_io_vectors.py) and are only read.
    set(_seeds "${PROJECT_SOURCE_DIR}/tests/vectors/io/fuzz_seeds/${_name}")
    if(_name STREQUAL "vnet")
        set(_seeds "${PROJECT_SOURCE_DIR}/tests/vectors/io/fuzz_seeds/segment")
    elseif(_name STREQUAL "ipv4" OR _name STREQUAL "run")
        set(_seeds "${PROJECT_SOURCE_DIR}/tests/vectors/io/fuzz_seeds/inner")
    elseif(_name STREQUAL "tcp" OR _name STREQUAL "udp")
        set(_seeds "${PROJECT_SOURCE_DIR}/tests/vectors/io/fuzz_seeds/l4")
    elseif(_name STREQUAL "link")
        set(_seeds "")
    endif()
    add_test(NAME ${_target} COMMAND ${_target} -runs=200000 -max_len=70000 "${_corpus}" ${_seeds})
    set_tests_properties(${_target} PROPERTIES
        ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
endforeach()

# Feature 5 §11.3 (M4): the allowed-IPs trie against a linear reference.
styx_add_fuzz_target(fuzz_session_trie trie_fuzz.cpp)
target_link_libraries(fuzz_session_trie PRIVATE styx::session)
set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/corpus/fuzz_session_trie")
file(MAKE_DIRECTORY "${_corpus}")
add_test(NAME fuzz_session_trie COMMAND fuzz_session_trie -runs=200000 -max_len=1024 "${_corpus}")
set_tests_properties(fuzz_session_trie PROPERTIES
    ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")

# Feature 6 §9: the §5 message validator, the route reply and the PTB builder.
set(_styx_pmtu_targets ctl route ptb)
foreach(_name IN LISTS _styx_pmtu_targets)
    list(FIND _styx_pmtu_targets ${_name} _index)
    set(_target fuzz_pmtu_${_name})
    styx_add_fuzz_target(${_target} pmtu_fuzz.cpp)
    target_compile_definitions(${_target} PRIVATE STYX_FUZZ_PMTU=${_index})
    target_link_libraries(${_target} PRIVATE styx::io styx::proto)
    set(_corpus "${CMAKE_CURRENT_BINARY_DIR}/corpus/${_target}")
    file(MAKE_DIRECTORY "${_corpus}")
    add_test(NAME ${_target} COMMAND ${_target} -runs=200000 -max_len=4096 "${_corpus}")
    set_tests_properties(${_target} PROPERTIES
        ENVIRONMENT_MODIFICATION "${STYX_SANITIZER_TEST_ENV}")
endforeach()
