# styx::crypto: the feature 1 §2.1 primitives over the vendored HACL*.
add_library(styx_crypto STATIC
    aead.cpp
    blake2s.cpp
    cpu_dispatch.cpp
    ct.cpp
    kdf.cpp
    locked_memory.cpp
    secret.cpp
    secret_slab.cpp
    x25519.cpp
    xaead.cpp)
add_library(styx::crypto ALIAS styx_crypto)

styx_engine_target(styx_crypto)
target_include_directories(styx_crypto PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_crypto PUBLIC styx::core PRIVATE styx::hacl)
