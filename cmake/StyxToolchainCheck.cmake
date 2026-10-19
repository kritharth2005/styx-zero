# Reject compilers older than CLAUDE.md allows (GCC 13+, Clang 18+) at
# configure time, instead of failing later inside a header. Clang 17 is
# excluded because its preprocessor reports __has_builtin(__atomic_*) as
# false in C++20/23 mode, which trips #error in liburcu's
# uatomic/builtins.h (decision 0004).

set(_styx_min_gcc 13)
set(_styx_min_clang 18)

foreach(_lang C CXX)
    set(_id "${CMAKE_${_lang}_COMPILER_ID}")
    set(_ver "${CMAKE_${_lang}_COMPILER_VERSION}")
    if(_id STREQUAL "GNU")
        if(_ver VERSION_LESS _styx_min_gcc)
            message(FATAL_ERROR "Styx needs GCC ${_styx_min_gcc}+; ${_lang} compiler is GCC ${_ver}.")
        endif()
    elseif(_id STREQUAL "Clang")
        if(_ver VERSION_LESS _styx_min_clang)
            message(FATAL_ERROR "Clang ${_styx_min_clang}+ required; ${_lang} compiler is Clang ${_ver} "
                                "(docs/decisions/0004-clang-18-floor.md).")
        endif()
    else()
        message(FATAL_ERROR "Styx supports GCC and Clang only; ${_lang} compiler is ${_id}.")
    endif()
endforeach()

if(NOT CMAKE_C_COMPILER_ID STREQUAL CMAKE_CXX_COMPILER_ID)
    message(FATAL_ERROR "C and C++ compilers must come from the same family "
                        "(${CMAKE_C_COMPILER_ID} vs ${CMAKE_CXX_COMPILER_ID}); sanitizer runtimes differ.")
endif()

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "Styx targets Linux only (feature 1, A3).")
endif()
