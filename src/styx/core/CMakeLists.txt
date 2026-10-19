add_library(styx_core STATIC
    assert.cpp)
add_library(styx::core ALIAS styx_core)

styx_engine_target(styx_core)

# Headers are included as "styx/core/...".
target_include_directories(styx_core PUBLIC "${PROJECT_SOURCE_DIR}/src")
