# Feature 2 §10, CF-1 (decision 0019).
#
# cmake -D EXEC=<styx_seccomp_exec> -D MODE=rejects_hook -D ENGINE=<styx-engine> -P check_seccomp.cmake
#   The release engine, given --test-ephemeral, exits 2 with its usage
#   message and is not killed: it never tried to open a socket or TUN device.
# cmake -D EXEC=... -D MODE=kills -D PROBE=<styx_seccomp_probe> -D WHAT=<call> -P ...
#   Control: the filter kills a program that makes the call (WHAT=none: it
#   lets a program that makes none of them run normally).
foreach(v EXEC MODE)
    if(NOT ${v})
        message(FATAL_ERROR "${v} not set")
    endif()
endforeach()

if(MODE STREQUAL "rejects_hook")
    foreach(args IN ITEMS "--test-ephemeral;/nonexistent" "--config;/nonexistent;--test-ephemeral;/nonexistent")
        execute_process(COMMAND ${EXEC} ${ENGINE} ${args}
            RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
        message(STATUS "styx-engine ${args}: exit ${rc}\n${err}")
        if(err MATCHES "killed by signal")
            message(FATAL_ERROR "styx-engine was killed under the seccomp filter: it tried to "
                "open a socket or TUN device before refusing --test-ephemeral")
        endif()
        if(NOT rc EQUAL 2)
            message(FATAL_ERROR "styx-engine ${args}: exit ${rc}, expected 2")
        endif()
        if(NOT err MATCHES "unknown option --test-ephemeral" OR NOT err MATCHES "usage: styx-engine")
            message(FATAL_ERROR "styx-engine ${args}: no 'unknown option' and usage message")
        endif()
    endforeach()
elseif(MODE STREQUAL "kills")
    execute_process(COMMAND ${EXEC} ${PROBE} ${WHAT}
        RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
    message(STATUS "probe ${WHAT}: exit ${rc}\n${out}${err}")
    if(WHAT STREQUAL "none")
        if(NOT rc EQUAL 0 OR NOT out MATCHES "none survived")
            message(FATAL_ERROR "a probe making no forbidden call did not run normally (exit ${rc})")
        endif()
    elseif(NOT err MATCHES "SIGSYS: a forbidden system call" OR out MATCHES "survived")
        message(FATAL_ERROR "the seccomp filter did not kill the ${WHAT} probe (exit ${rc})")
    endif()
else()
    message(FATAL_ERROR "unknown MODE ${MODE}")
endif()
