# Reject compilers older than CLAUDE.md allows (GCC 13+, Clang 17+) at
# configure time, instead of failing later on a missing C++23 feature.

set(_styx_min_gcc 13)
set(_styx_min_clang 17)

foreach(_lang C CXX)
    set(_id "${CMAKE_${_lang}_COMPILER_ID}")
    set(_ver "${CMAKE_${_lang}_COMPILER_VERSION}")
    if(_id STREQUAL "GNU")
        if(_ver VERSION_LESS _styx_min_gcc)
            message(FATAL_ERROR "Styx needs GCC ${_styx_min_gcc}+; ${_lang} compiler is GCC ${_ver}.")
        endif()
    elseif(_id STREQUAL "Clang")
        if(_ver VERSION_LESS _styx_min_clang)
            message(FATAL_ERROR "Styx needs Clang ${_styx_min_clang}+; ${_lang} compiler is Clang ${_ver}.")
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
