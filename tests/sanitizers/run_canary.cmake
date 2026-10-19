# Runs ubsan_gate_canary and passes only if UBSan reported the misaligned
# access AND stopped the process before it continued. Halting may be an
# exit (GCC) or an abort signal (Clang with abort_on_error=1); both count.
# Usage: cmake -D CANARY=<path> -P run_canary.cmake
execute_process(COMMAND "${CANARY}"
    RESULT_VARIABLE result OUTPUT_VARIABLE out ERROR_VARIABLE err)
set(all "${out}${err}")
message("${all}")
if(result EQUAL 0)
    message(FATAL_ERROR "canary exited 0: UBSan did not halt the process")
endif()
if(NOT all MATCHES "runtime error: member access within misaligned address")
    message(FATAL_ERROR "canary did not produce the expected UBSan alignment report (result: ${result})")
endif()
if(all MATCHES "CANARY-CONTINUED")
    message(FATAL_ERROR "canary continued after the report")
endif()
message(STATUS "canary halted on the unlisted alignment report (result: ${result})")
