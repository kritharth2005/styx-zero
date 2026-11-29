# styx::session: handshake, cookies, timestamps (feature 1 §2.2 to §3, M3).
add_library(styx_session STATIC
    cookie.cpp
    handshake.cpp
    index_table.cpp
    noise.cpp
    random.cpp
    rate_limiter.cpp
    tai64n.cpp)
add_library(styx::session ALIAS styx_session)
styx_engine_target(styx_session)
target_include_directories(styx_session PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_session PUBLIC styx::core styx::crypto styx::proto)
