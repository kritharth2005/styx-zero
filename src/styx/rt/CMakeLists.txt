# styx::rt (feature 2 §2, §4, §5, §7): the engine's runtime primitives.
# Rings, doorbells and the seqlock are header-only templates; the buffer
# pool's cold paths and the timer wheel are in .cpp files. System calls go
# through styx::os.
add_library(styx_rt STATIC
    buffer_pool.cpp
    timer_wheel.cpp)
add_library(styx::rt ALIAS styx_rt)
styx_engine_target(styx_rt)
target_include_directories(styx_rt PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_rt PUBLIC styx::os styx::core)

# Buffer generations and owner-thread checks (§5.2): on in Debug and in
# every sanitizer build, off in Release. PUBLIC, so every user of BufId sees
# the same layout.
if(CMAKE_BUILD_TYPE STREQUAL "Debug" OR STYX_SANITIZE)
    target_compile_definitions(styx_rt PUBLIC STYX_POOL_CHECKS=1)
else()
    target_compile_definitions(styx_rt PUBLIC STYX_POOL_CHECKS=0)
endif()
