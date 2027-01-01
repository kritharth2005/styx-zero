# Feature 1 M5: interop against Linux kernel WireGuard and wireguard-go in
# network namespaces (§10.4). Test-only. The tools build with every test
# build, so the sanitizer, 32-bit and lint jobs check them; the tests are
# registered only with -DSTYX_NETNS_TESTS=ON (the `netns` presets), need root,
# and carry the ctest label "netns". Decision 0016.

foreach(tool peer stream flood capture)
    add_executable(styx_netns_${tool} ${tool}.cpp)
    styx_target_defaults(styx_netns_${tool})
    target_link_libraries(styx_netns_${tool} PRIVATE styx::session)
endforeach()
target_link_libraries(styx_netns_flood PRIVATE Threads::Threads)

# Test hooks (decision 0016, "The ephemeral-injection flag"): the peer's
# --test-ephemeral flag, which fixes the first handshake ephemeral for the
# §10.1 transcript check, exists only when STYX_NETNS_TESTS is on, and only in
# this one test executable. Release build types refuse the option.
if(STYX_NETNS_TESTS)
    if(CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
        message(FATAL_ERROR "STYX_NETNS_TESTS compiles test hooks into styx_netns_peer; "
            "it is not allowed in a ${CMAKE_BUILD_TYPE} build (use the `netns` preset).")
    endif()
    target_compile_definitions(styx_netns_peer PRIVATE STYX_NETNS_TEST_HOOKS=1)
else()
    # Every build without the hooks (release included) proves the flag is
    # absent: the peer must reject it, and its bytes must not contain it.
    add_test(NAME NetnsPeer.TestHooksAbsentWithoutNetnsTests
        COMMAND ${CMAKE_COMMAND} -D PEER=$<TARGET_FILE:styx_netns_peer>
                -P ${CMAKE_CURRENT_SOURCE_DIR}/check_no_test_hooks.cmake)
endif()

add_subdirectory(engine)

if(NOT STYX_NETNS_TESTS)
    return()
endif()

# wireguard-go at the commit pinned for the vector cross-check
# (tools/xcheck/go.mod, decision 0007), so both uses test the same code.
find_program(STYX_GO go REQUIRED)
find_program(STYX_WG wg REQUIRED)        # wireguard-tools, configures both peers
find_program(STYX_IP ip REQUIRED)        # iproute2
find_program(STYX_TC tc REQUIRED)        # netem for the simultaneous scenario
set(STYX_WIREGUARD_GO ${CMAKE_CURRENT_BINARY_DIR}/wireguard-go)
add_custom_command(OUTPUT ${STYX_WIREGUARD_GO}
    COMMAND ${CMAKE_COMMAND} -E env GOFLAGS=-mod=readonly CGO_ENABLED=0
            ${STYX_GO} build -trimpath -o ${STYX_WIREGUARD_GO} golang.zx2c4.com/wireguard
    WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tools/xcheck
    DEPENDS ${PROJECT_SOURCE_DIR}/tools/xcheck/go.mod ${PROJECT_SOURCE_DIR}/tools/xcheck/go.sum
    COMMENT "Building wireguard-go at the tools/xcheck/go.mod pin"
    VERBATIM)
add_custom_target(styx_wireguard_go ALL DEPENDS ${STYX_WIREGUARD_GO})

set(_env
    STYX_NETNS_PEER=$<TARGET_FILE:styx_netns_peer>
    STYX_NETNS_STREAM=$<TARGET_FILE:styx_netns_stream>
    STYX_NETNS_FLOOD=$<TARGET_FILE:styx_netns_flood>
    STYX_NETNS_CAPTURE=$<TARGET_FILE:styx_netns_capture>
    STYX_PYTHON=${Python3_EXECUTABLE}
    WIREGUARD_GO=${STYX_WIREGUARD_GO}
    STYX_NETNS_LOGS=${CMAKE_CURRENT_BINARY_DIR}/logs)
# §10.1: one transcript captured from a real (kernel) WireGuard handshake,
# cross-checked against the Python reference implementation.
add_test(NAME Netns.kernel.transcript.styx_initiates
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh transcript kernel styx)
set_tests_properties(Netns.kernel.transcript.styx_initiates PROPERTIES
    LABELS netns TIMEOUT 90 ENVIRONMENT "${_env}")

foreach(impl kernel wggo)
    foreach(case
            "basic styx" "basic stock" "simultaneous both" "cookie styx" "cookie stock"
            "clock-back styx" "rekey styx" "rekey stock")
        separate_arguments(args UNIX_COMMAND "${case}")
        list(GET args 0 scenario)
        list(GET args 1 role)
        set(name Netns.${impl}.${scenario}.${role}_initiates)
        add_test(NAME ${name}
            COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh ${scenario} ${impl} ${role})
        set_tests_properties(${name} PROPERTIES
            LABELS netns TIMEOUT 90 ENVIRONMENT "${_env}")
        if(scenario STREQUAL "rekey")
            # One paced stream at a time: four concurrent 2 x 16k pps streams
            # (plus wireguard-go's own threads) lost about 2% to CPU
            # contention on a 20-thread host, with no rekey involved.
            # Decision 0016.
            set_tests_properties(${name} PROPERTIES
                TIMEOUT 300 RESOURCE_LOCK styx_netns_stream)
        endif()
    endforeach()
endforeach()

# Feature 2 M3 (§12): the engine in the same scenarios (run.sh engine mode,
# decision 0024), at W = 1, 2 and 4, against both stock implementations,
# with the alloc guard preloaded. basic: each side initiates once. cookie:
# the stock peer initiates to the engine under a real flood. roam: the
# stock peer moves mid-transfer. rekey: the full W x implementation x role
# matrix, about 3 min a run. W = 4 (4 runs) carries label netns; W = 1 and
# W = 2 (8 runs) also carry label slow, which the netns preset leaves out and
# the netns-slow preset runs. With Feature 1's 4 rekey runs that puts 8 in
# each CI job (decision 0024).
set(_engine_env ${_env}
    STYX_NETNS_ENGINE=$<TARGET_FILE:styx-engine>
    STYX_ALLOC_GUARD=$<TARGET_FILE:styx_alloc_guard>)
foreach(workers 1 2 4)
    foreach(impl kernel wggo)
        set(cases "basic styx" "basic stock" "cookie stock" "roam stock"
            "rekey styx" "rekey stock")
        set(rekey_label netns)
        if(NOT workers EQUAL 4)
            set(rekey_label netns slow)
        endif()
        foreach(case IN LISTS cases)
            separate_arguments(args UNIX_COMMAND "${case}")
            list(GET args 0 scenario)
            list(GET args 1 role)
            set(name NetnsEngine.w${workers}.${impl}.${scenario}.${role}_initiates)
            add_test(NAME ${name}
                COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh ${scenario} ${impl} ${role})
            set_tests_properties(${name} PROPERTIES
                LABELS netns TIMEOUT 120
                ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=${workers}")
            if(scenario STREQUAL "rekey")
                set_tests_properties(${name} PROPERTIES
                    LABELS "${rekey_label}" TIMEOUT 300 RESOURCE_LOCK styx_netns_stream)
            elseif(scenario STREQUAL "roam")
                set_tests_properties(${name} PROPERTIES RESOURCE_LOCK styx_netns_stream)
            endif()
        endforeach()
    endforeach()
endforeach()

# Feature 5 §11.2 (M2): the engine scenarios again with StealAlways (J_min = 1,
# T = 0), so every job, receive (M2) and send (M3), goes through the deque
# and helpers can take it. Needs styx-engine-testhooks. W = 1 exercises the deque without helpers.
set(_steal_env ${_env}
    STYX_NETNS_ENGINE=$<TARGET_FILE:styx-engine-testhooks>
    STYX_ALLOC_GUARD=$<TARGET_FILE:styx_alloc_guard>
    STYX_ENGINE_STEAL_ALWAYS=1)
foreach(workers 1 2 4)
    foreach(impl kernel wggo)
        foreach(case "basic styx" "basic stock" "cookie stock" "roam stock" "rekey styx")
            separate_arguments(args UNIX_COMMAND "${case}")
            list(GET args 0 scenario)
            list(GET args 1 role)
            set(name NetnsSteal.w${workers}.${impl}.${scenario}.${role}_initiates)
            add_test(NAME ${name}
                COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh ${scenario} ${impl} ${role})
            set_tests_properties(${name} PROPERTIES
                LABELS netns TIMEOUT 120
                ENVIRONMENT "${_steal_env};STYX_ENGINE_WORKERS=${workers}")
            if(scenario STREQUAL "rekey")
                set_tests_properties(${name} PROPERTIES
                    LABELS "netns;slow" TIMEOUT 300 RESOURCE_LOCK styx_netns_stream)
            elseif(scenario STREQUAL "roam")
                set_tests_properties(${name} PROPERTIES RESOURCE_LOCK styx_netns_stream)
            endif()
        endforeach()
    endforeach()
endforeach()
# 0048's three tests and the GRO run with StealAlways (§7).
foreach(case "w1 stale-learned kernel" "w1 small-underlay kernel" "w2 tun-deleted kernel"
        "w2 gro engine")
    separate_arguments(args UNIX_COMMAND "${case}")
    list(GET args 0 w)
    list(GET args 1 scenario)
    list(GET args 2 impl)
    string(SUBSTRING ${w} 1 -1 workers)
    set(name NetnsSteal.${w}.${impl}.${scenario})
    add_test(NAME ${name}
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh ${scenario} ${impl} styx)
    set_tests_properties(${name} PROPERTIES
        LABELS netns TIMEOUT 300 RESOURCE_LOCK styx_netns_stream
        ENVIRONMENT "${_steal_env};STYX_ENGINE_WORKERS=${workers}")
endforeach()

# Feature 5 §11.3 (M2), the stall test that decides A1: a helper holding peer
# A's job for 10 ms must not delay peers B and C on the same owner; again with
# the helper at SCHED_IDLE beside a CPU hog.
# 0064: stall-bulk runs A unpaced, so full jobs put the owner in push mode.
foreach(variant "stall 0 300M 0" "stall-idle 1 300M 0" "stall-bulk 0 0 1")
    separate_arguments(args UNIX_COMMAND "${variant}")
    list(GET args 0 label)
    list(GET args 1 idle)
    list(GET args 2 rate)
    list(GET args 3 bulk)
    set(name NetnsSteal.w2.kernel.${label})
    add_test(NAME ${name} COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh stall kernel styx)
    set_tests_properties(${name} PROPERTIES
        LABELS netns TIMEOUT 300 RESOURCE_LOCK styx_netns_stream
        ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2;STYX_STALL_IDLE=${idle};STYX_STALL_RATE=${rate};STYX_STALL_BULK=${bulk};STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
endforeach()

# Feature 5 §11.2 (M3), the send pipeline at W = 4: nonce uniqueness over 60 s
# (testhooks log); against both stock peers, a rekey while TCP saturates both
# ways with StealAlways (label slow: over 2 minutes), and no inner TCP segment
# going backwards at the TUN at W = 1 or 4 (testhooks check, decision 0060).
add_test(NAME NetnsPipeline.w4.kernel.nonce COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh nonce kernel styx)
set_tests_properties(NetnsPipeline.w4.kernel.nonce PROPERTIES
    LABELS netns TIMEOUT 300 RESOURCE_LOCK styx_netns_stream
    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=4;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
# Features 1 to 5 together: roaming and a rekey under bulk TCP, nonce and order checks on.
add_test(NAME NetnsPipeline.w4.kernel.combo COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh combo kernel styx)
set_tests_properties(NetnsPipeline.w4.kernel.combo PROPERTIES
    LABELS "netns;slow" TIMEOUT 400 RESOURCE_LOCK styx_netns_stream
    ENVIRONMENT "${_steal_env};STYX_ENGINE_WORKERS=4;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
# Feature 6 M2 (§9 tests 2, 7, 9, 10): E from the local link MTU; a fixed
# settled E with PTBs; forged ICMP ignored; the PTB limit under a flood.
foreach(workers 1 2 4)
    foreach(offload auto off)
        add_test(NAME NetnsMtu.w${workers}.${offload}.local-link
            COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh mtu-local kernel styx)
        set_tests_properties(NetnsMtu.w${workers}.${offload}.local-link PROPERTIES
            LABELS netns TIMEOUT 120
            ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=${workers};STYX_ENGINE_OFFLOAD=${offload}")
    endforeach()
endforeach()
add_test(NAME NetnsMtu.w2.fixed-path COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh mtu-fixed kernel styx)
set_tests_properties(NetnsMtu.w2.fixed-path PROPERTIES
    LABELS netns TIMEOUT 120
    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
add_test(NAME NetnsMtu.w2.forged-icmp COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh forged-icmp kernel styx)
set_tests_properties(NetnsMtu.w2.forged-icmp PROPERTIES
    LABELS netns TIMEOUT 120 ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2")
add_test(NAME NetnsMtu.w2.ptb-flood COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh ptb-flood kernel styx)
set_tests_properties(NetnsMtu.w2.ptb-flood PROPERTIES
    LABELS netns TIMEOUT 180 RESOURCE_LOCK styx_netns_stream
    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
# Feature 6 §9 tests 1, 4, 6 (M3): engine against engine across two routers
# that drop ICMP; IPv4 and IPv6 outside. IPv6 has no 1340 case: a path that
# cannot carry inner 1280 has no working IPv6 tunnel without ICMP (0072).
foreach(workers 1 2 4)
    foreach(case 1500-4 1492-4 1400-4 1340-4 1500-6 1492-6 1400-6)
        add_test(NAME NetnsMtu.w${workers}.path-${case}
            COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh pmtu-path-${case} engine styx)
        set_tests_properties(NetnsMtu.w${workers}.path-${case} PROPERTIES
            LABELS netns TIMEOUT 120 ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=${workers}")
    endforeach()
endforeach()
add_test(NAME NetnsMtu.w2.loss COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh pmtu-loss engine styx)
set_tests_properties(NetnsMtu.w2.loss PROPERTIES
    LABELS netns TIMEOUT 180 ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2")
add_test(NAME NetnsMtu.w2.small COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh pmtu-small engine styx)
set_tests_properties(NetnsMtu.w2.small PROPERTIES
    LABELS netns TIMEOUT 120 ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2")
# §9 tests 3 and 5 (M4): the path shrinks and grows under a transfer (the
# testhooks engine raises every 10 s); B roams from a 1500 to a 1400 path.
foreach(fam 4 6)
    add_test(NAME NetnsMtu.w2.shrink-${fam} COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh pmtu-shrink-${fam} engine styx)
    set_tests_properties(NetnsMtu.w2.shrink-${fam} PROPERTIES
        LABELS netns TIMEOUT 300
        ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
endforeach()
add_test(NAME NetnsMtu.w2.roam COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh pmtu-roam engine styx)
set_tests_properties(NetnsMtu.w2.roam PROPERTIES
    LABELS netns TIMEOUT 180 ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2")
# §9 test 8: at most 3 hellos to stock WireGuard, no extra handshake.
foreach(impl kernel wggo)
    add_test(NAME NetnsMtu.w2.${impl}.stock COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh pmtu-stock ${impl} styx)
    set_tests_properties(NetnsMtu.w2.${impl}.stock PROPERTIES
        LABELS netns TIMEOUT 120 ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2")
endforeach()
# Feature 6 C6: a §5 hello is authenticated, then dropped, by every stock
# receiver; a Styx receiver acks it (M3).
foreach(impl kernel wggo engine)
    add_test(NAME NetnsMtu.${impl}.hello COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh hello ${impl} styx)
    set_tests_properties(NetnsMtu.${impl}.hello PROPERTIES
        LABELS netns TIMEOUT 120
        ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
endforeach()
# Feature 3 §8.1: a keepalive within 1 s of a resume and of a path change.
add_test(NAME NetnsLifecycle.w2.kernel.resume COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh resume kernel styx)
set_tests_properties(NetnsLifecycle.w2.kernel.resume PROPERTIES
    LABELS netns TIMEOUT 120
    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
foreach(impl kernel wggo)
    add_test(NAME NetnsPipeline.w4.${impl}.rekey-load
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh rekey-load ${impl} styx)
    set_tests_properties(NetnsPipeline.w4.${impl}.rekey-load PROPERTIES
        LABELS "netns;slow" TIMEOUT 400 RESOURCE_LOCK styx_netns_stream
        ENVIRONMENT "${_steal_env};STYX_ENGINE_WORKERS=4")
    add_test(NAME NetnsPipeline.w4.${impl}.ofo COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh ofo ${impl} styx)
    set_tests_properties(NetnsPipeline.w4.${impl}.ofo PROPERTIES
        LABELS netns TIMEOUT 300 RESOURCE_LOCK styx_netns_stream
        ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=4;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
endforeach()

# Feature 5 §11.2 (M4): run-time peers under traffic. The testhooks engine
# removes and re-adds the live (stock) peer 7 times while pings run both ways.
foreach(impl kernel wggo)
    add_test(NAME NetnsPipeline.w4.${impl}.churn COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh churn ${impl} styx)
    set_tests_properties(NetnsPipeline.w4.${impl}.churn PROPERTIES
        LABELS netns TIMEOUT 300 RESOURCE_LOCK styx_netns_stream
        ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=4;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
endforeach()

# Feature 3 §11.3 (M2): lost handshake at rekey. The rekey matrix's stream
# with the first k = 1, 3 and 11 rekey initiations dropped by an nftables
# rule, at W = 1 and 4, against both stock implementations, both roles: 24
# runs of 3 to 4 min each. Label "lifecycle" (decision 0033: Feature 3's
# netns tests run as their own CI job, preset netns-lifecycle) and "slow"
# (§11.3: over 2 minutes); the netns and netns-slow presets leave them out.
foreach(workers 1 4)
    foreach(impl kernel wggo)
        foreach(role styx stock)
            foreach(k 1 3 11)
                set(name NetnsLifecycle.w${workers}.${impl}.lost-handshake-k${k}.${role}_initiates)
                add_test(NAME ${name}
                    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh lost-handshake ${impl} ${role})
                set_tests_properties(${name} PROPERTIES
                    LABELS "lifecycle;slow" TIMEOUT 420 RESOURCE_LOCK styx_netns_stream
                    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=${workers};STYX_LOST_K=${k}")
            endforeach()
        endforeach()
    endforeach()
endforeach()

# Feature 2 M4 (§12; decision 0025), at W = 2 against the kernel:
# crashloop: 100 x SIGKILL at a random time during traffic, then restart;
# traffic flows both ways within 10 s each time. sigterm: SIGTERM under
# load exits 0 within 1 s. wedge: styx-engine-testhooks wedges the peer's
# owner worker; the liveness check aborts within 7 s. backpressure: a worker
# waiting 8 s for room in its UDP send buffer is not taken for stuck.
# socket-drops (decision 0028): datagrams the kernel drops at a stalled
# worker's full UDP socket are counted and warned about.
foreach(scenario crashloop sigterm wedge backpressure socket-drops)
    set(name NetnsEngine.w2.kernel.${scenario})
    add_test(NAME ${name}
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh ${scenario} kernel styx)
    set_tests_properties(${name} PROPERTIES
        LABELS netns TIMEOUT 600 RESOURCE_LOCK styx_netns_stream
        ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2;STYX_NETNS_TESTHOOKS=$<TARGET_FILE:styx-engine-testhooks>")
endforeach()

# Feature 4 M3 (0041): engine to engine with GRO on the veth pair, so the
# multi-datagram GRO receive path runs. W = 2 also runs the owner check.
add_test(NAME NetnsEngine.w2.engine.gro
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh gro engine styx)
set_tests_properties(NetnsEngine.w2.engine.gro PROPERTIES
    LABELS netns TIMEOUT 300 RESOURCE_LOCK styx_netns_stream
    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2")

# Feature 4 §11.2 (M4): a 30 s TCP flow each way at the default socket
# buffers; retransmissions and UDP drops are logged for M5 (0043).
add_test(NAME NetnsEngine.w1.kernel.tcp-drops
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh tcp-drops kernel styx)
set_tests_properties(NetnsEngine.w1.kernel.tcp-drops PROPERTIES
    LABELS netns TIMEOUT 300 RESOURCE_LOCK styx_netns_stream
    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=1")

# VM check bug 1 (0048): a responder with only a learned endpoint
# rehandshakes once its data goes unanswered for 15 s.
add_test(NAME NetnsEngine.w1.kernel.stale-learned
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh stale-learned kernel styx)
set_tests_properties(NetnsEngine.w1.kernel.stale-learned PROPERTIES
    LABELS netns TIMEOUT 120
    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=1")

# VM check bug 2 (0048): a 1280-byte underlay under a 1420 tunnel; GSO
# messages over the path MTU go out as singles the kernel fragments.
add_test(NAME NetnsEngine.w1.kernel.small-underlay
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh small-underlay kernel styx)
set_tests_properties(NetnsEngine.w1.kernel.small-underlay PROPERTIES
    LABELS netns TIMEOUT 120 RESOURCE_LOCK styx_netns_stream
    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=1")

# VM check bug 3 (0048): the TUN deleted under a running engine; the
# workers stop reading it and the engine exits 1 for systemd.
add_test(NAME NetnsEngine.w2.kernel.tun-deleted
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/run.sh tun-deleted kernel styx)
set_tests_properties(NetnsEngine.w2.kernel.tun-deleted PROPERTIES
    LABELS netns TIMEOUT 60
    ENVIRONMENT "${_engine_env};STYX_ENGINE_WORKERS=2")

# run.sh dumps its state 10 s before the ctest timeout, which kills it
# with no logs (0077 CI split follow-up).
get_property(_netns_tests DIRECTORY PROPERTY TESTS)
foreach(_t IN LISTS _netns_tests)
    get_test_property(${_t} TIMEOUT _timeout)
    if(_timeout)
        set_property(TEST ${_t} APPEND PROPERTY ENVIRONMENT "STYX_NETNS_TIMEOUT=${_timeout}")
    endif()
endforeach()
