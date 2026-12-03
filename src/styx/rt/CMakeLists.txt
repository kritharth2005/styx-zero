# styx::rt (feature 2 §2, §5, §7): the engine's runtime primitives. Rings,
# doorbells and the seqlock are header-only templates; system calls go
# through styx::os.
add_library(styx_rt INTERFACE)
add_library(styx::rt ALIAS styx_rt)
target_include_directories(styx_rt INTERFACE "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_rt INTERFACE styx::os styx::core)
target_compile_features(styx_rt INTERFACE cxx_std_23)
