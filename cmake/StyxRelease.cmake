# Release builds put every function and object in its own section and let
# the linker drop the ones nothing references (decision 0013). The main
# beneficiary is vendored code: Hacl_HMAC.c references HMAC over SHA-1/2/3,
# MD5 and BLAKE2b, which Styx never calls (decision 0010).
#
# Set through the per-configuration flag variables, so it reaches vendored
# HACL* and liburcu's own build (cmake/StyxLiburcu.cmake passes
# CMAKE_C_FLAGS_<CONFIG> to its configure) as well as first-party code.
# Chosen over LTO: same effect on dead code, the same on GCC and Clang, and
# no LTO-aware archiver or cross-module code generation to verify.

foreach(_lang C CXX)
    string(APPEND CMAKE_${_lang}_FLAGS_RELEASE " -ffunction-sections -fdata-sections")
endforeach()
string(APPEND CMAKE_EXE_LINKER_FLAGS_RELEASE " -Wl,--gc-sections")
string(APPEND CMAKE_SHARED_LINKER_FLAGS_RELEASE " -Wl,--gc-sections")
