# styx::session: handshake, cookies, timestamps (feature 1 §2.2 to §3, M3);
# keypairs, slots, sending and receiving (§4 to §6, M4).
add_library(styx_session STATIC
    allowed_ips.cpp
    cookie.cpp
    handshake.cpp
    index_table.cpp
    memlock.cpp
    noise.cpp
    prefix_trie.cpp
    random.cpp
    rate_limiter.cpp
    sessions.cpp
    tai64n.cpp)
add_library(styx::session ALIAS styx_session)
styx_engine_target(styx_session)
target_include_directories(styx_session PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_session PUBLIC styx::core styx::crypto styx::proto styx::urcu_memb)
