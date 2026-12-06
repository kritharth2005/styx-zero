# cmake -D BIN=<styx-engine-testhooks> -D WORK=<dir> -P check_testhooks.cmake
# The hook option is accepted (with a valid key file) and removed before the
# engine's own parser runs; everything else behaves as styx-engine.
foreach(v BIN WORK)
    if(NOT ${v})
        message(FATAL_ERROR "${v} not set")
    endif()
endforeach()
set(key "${WORK}/test-ephemeral.key")
# A fixed, public test value (32 zero bytes), never a real key.
file(WRITE "${key}" "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")

execute_process(COMMAND ${BIN} --test-ephemeral ${key} --version
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
if(NOT rc EQUAL 0 OR NOT out MATCHES "^styx-engine ")
    message(FATAL_ERROR "--test-ephemeral KEY --version: exit ${rc}, out '${out}', err '${err}'")
endif()

execute_process(COMMAND ${BIN} --test-ephemeral
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
if(NOT rc EQUAL 2 OR NOT err MATCHES "--test-ephemeral needs a file")
    message(FATAL_ERROR "--test-ephemeral without a file: exit ${rc}, err '${err}'")
endif()

execute_process(COMMAND ${BIN} --bogus
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
if(NOT rc EQUAL 2 OR NOT err MATCHES "unknown option --bogus")
    message(FATAL_ERROR "--bogus: exit ${rc}, err '${err}'")
endif()
file(REMOVE "${key}")
message(STATUS "styx-engine-testhooks accepts --test-ephemeral and is otherwise styx-engine")
