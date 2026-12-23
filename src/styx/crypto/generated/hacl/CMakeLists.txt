# Build of the vendored HACL* tree. Not generated; maintained by hand.
# The files under src/ and karamel/ are generated and are never edited; refresh
# them only with tools/regen/vendor-hacl.sh. Packaging choice and dispatch
# behaviour: docs/decisions/0001-k4-hacl-packaging.md.
#
# Upstream configures with a ./configure script that writes config.h and a
# Makefile.config. The block below reproduces its decisions for the three
# targets Styx builds (dist/gcc-compatible/configure at the pinned commit):
#
#                        x86_64      aarch64     i686 (CI only)
#   TARGET_ARCHITECTURE  X64         ARM8        X86
#   Vale asm + inline    yes         no          no
#   VEC128 / flags       yes, -mavx  yes, +simd  no
#   VEC256 / flags       yes, -mavx2 no          no
#   _addcarry intrin.    yes         no          yes
#   unsigned __int128    yes         yes         no (KRML_VERIFIED_UINT128)

set(_hacl_dir "${CMAKE_CURRENT_SOURCE_DIR}/src")

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    set(_hacl_arch x64)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    set(_hacl_arch arm8)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^i[3-6]86$")
    set(_hacl_arch x86)
else()
    message(FATAL_ERROR "HACL* build: unsupported processor '${CMAKE_SYSTEM_PROCESSOR}' (feature 1, A3).")
endif()

# Sources for the primitives in feature 1 §2.1 and their CPU dispatch.
# HMAC-BLAKE2s is HACL*'s verified Hacl_HMAC_compute_blake2s_32 (decision
# 0010). Hacl_HMAC.c also defines HMAC over SHA-1/2/3, MD5 and BLAKE2b, so
# those hashes are compiled to resolve its references; Styx never calls them.
set(_hacl_sources
    EverCrypt_AutoConfig2.c
    # ChaCha20-Poly1305 (AEAD)
    EverCrypt_Chacha20Poly1305.c
    Hacl_AEAD_Chacha20Poly1305.c
    Hacl_Chacha20.c
    Hacl_MAC_Poly1305.c
    # X25519
    EverCrypt_Curve25519.c
    Hacl_Curve25519_51.c
    # BLAKE2s (HASH and keyed MAC)
    Hacl_Hash_Blake2s.c
    # HMAC-BLAKE2s, and what Hacl_HMAC.c references
    Hacl_HMAC.c
    Hacl_Hash_Blake2b.c
    Hacl_Hash_MD5.c
    Hacl_Hash_SHA1.c
    Hacl_Hash_SHA2.c
    Hacl_Hash_SHA3.c
    # Non-elidable zeroize (explicit_bzero on Linux)
    Lib_Memzero0.c)

set(_hacl_vec128_sources
    Hacl_AEAD_Chacha20Poly1305_Simd128.c
    Hacl_Chacha20_Vec128.c
    Hacl_MAC_Poly1305_Simd128.c
    Hacl_Hash_Blake2s_Simd128.c)
set(_hacl_vec256_sources
    Hacl_AEAD_Chacha20Poly1305_Simd256.c
    Hacl_Chacha20_Vec256.c
    Hacl_MAC_Poly1305_Simd256.c)

set(HACL_CAN_COMPILE_VALE 0)
set(HACL_CAN_COMPILE_INLINE_ASM 0)
set(HACL_CAN_COMPILE_INTRINSICS 0)
set(HACL_CAN_COMPILE_VEC128 0)
set(HACL_CAN_COMPILE_VEC256 0)
set(HACL_CAN_COMPILE_UINT128 1)

if(_hacl_arch STREQUAL "x64")
    set(HACL_TARGET_ARCHITECTURE TARGET_ARCHITECTURE_ID_X64)
    set(HACL_CAN_COMPILE_VALE 1)
    set(HACL_CAN_COMPILE_INLINE_ASM 1)
    set(HACL_CAN_COMPILE_INTRINSICS 1)
    set(HACL_CAN_COMPILE_VEC128 1)
    set(HACL_CAN_COMPILE_VEC256 1)
    set(_hacl_vec128_flags -mavx)
    set(_hacl_vec256_flags -mavx -mavx2)
elseif(_hacl_arch STREQUAL "arm8")
    set(HACL_TARGET_ARCHITECTURE TARGET_ARCHITECTURE_ID_ARM8)
    set(HACL_CAN_COMPILE_VEC128 1)
    set(_hacl_vec128_flags -march=armv8-a+simd)
else()
    set(HACL_TARGET_ARCHITECTURE TARGET_ARCHITECTURE_ID_X86)
    set(HACL_CAN_COMPILE_INTRINSICS 1)
    set(HACL_CAN_COMPILE_UINT128 0)
endif()

if(HACL_CAN_COMPILE_VALE)
    enable_language(ASM)
    # Inline-asm Curve25519_64 needs only the CPUID probes from Vale's .S.
    list(APPEND _hacl_sources Hacl_Curve25519_64.c cpuid-x86_64-linux.S)
endif()
list(TRANSFORM _hacl_vec128_sources PREPEND "${_hacl_dir}/")
list(TRANSFORM _hacl_vec256_sources PREPEND "${_hacl_dir}/")
# Not generated: Styx's one-pass AEAD on HACL*'s AVX2 parts (decision 0047).
# It includes a generated .c, so it builds here with the same flags.
list(APPEND _hacl_vec256_sources "${PROJECT_SOURCE_DIR}/src/styx/crypto/detail/aead_avx2.c")
list(TRANSFORM _hacl_sources PREPEND "${_hacl_dir}/")

# Vector ISA flags go on these files only. Applying -mavx2 to the whole
# library would let the compiler emit AVX2 in scalar code, which would then
# fault with SIGILL on CPUs the runtime dispatch is meant to protect.
if(HACL_CAN_COMPILE_VEC128)
    list(APPEND _hacl_sources ${_hacl_vec128_sources})
    set_source_files_properties(${_hacl_vec128_sources}
        PROPERTIES COMPILE_OPTIONS "${_hacl_vec128_flags}")
endif()
if(HACL_CAN_COMPILE_VEC256)
    list(APPEND _hacl_sources ${_hacl_vec256_sources})
    set_source_files_properties(${_hacl_vec256_sources}
        PROPERTIES COMPILE_OPTIONS "${_hacl_vec256_flags}")
endif()

configure_file(config.h.in "${CMAKE_CURRENT_BINARY_DIR}/config/config.h" @ONLY)

add_library(styx_hacl STATIC ${_hacl_sources})
add_library(styx::hacl ALIAS styx_hacl)

set_target_properties(styx_hacl PROPERTIES
    C_STANDARD 11
    C_EXTENSIONS ON           # upstream builds with -std=gnu11
    POSITION_INDEPENDENT_CODE ON)

# SYSTEM: generated headers are included from first-party C++ later, and our
# -Werror warning set must not apply to code we may not edit.
target_include_directories(styx_hacl SYSTEM PUBLIC
    "${_hacl_dir}"
    "${CMAKE_CURRENT_SOURCE_DIR}/karamel/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/karamel/krmllib/dist/minimal"
    "${CMAKE_CURRENT_BINARY_DIR}/config")

# aead.cpp calls the one-pass AEAD only where it is built (decision 0047).
if(HACL_CAN_COMPILE_VEC256)
    target_compile_definitions(styx_hacl PUBLIC STYX_AEAD_AVX2=1)
endif()

if(NOT HACL_CAN_COMPILE_UINT128)
    target_compile_definitions(styx_hacl PUBLIC KRML_VERIFIED_UINT128)
endif()

# Same suppressions as upstream's Makefile: these warnings come from the
# generator's output style (redundant parentheses, KRML_DEPRECATED markers,
# #warning in krmllib) and cannot be fixed without editing generated code.
target_compile_options(styx_hacl PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-Wno-parentheses -Wno-deprecated-declarations -Wno-cpp>)
