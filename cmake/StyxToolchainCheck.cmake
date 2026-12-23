# Reject compilers older than docs/ENGINEERING.md allows (GCC 13+, Clang 19+) at
# configure time, instead of failing later inside a header. Clang 18
# reports __cpp_concepts as 201907L, so libstdc++'s <expected> declares no
# std::expected (decision 0011). Clang 17 also misreports
# __has_builtin(__atomic_*), which liburcu needs (decision 0004).

set(_styx_min_gcc 13)
set(_styx_min_clang 19)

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
                                "(docs/decisions/0011-clang-19-floor.md).")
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
