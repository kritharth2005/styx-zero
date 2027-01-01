# styx::io (feature 4 §5, §6, §3.2, §13): the data path's pure kernels:
# checksums, the segmenter and the coalescer. No system calls (styx::os
# makes them) and no allocation on the data path.
add_library(styx_io STATIC
    csum.cpp
    csum_avx2.cpp
    headers.cpp
    segmenter.cpp
    coalescer.cpp
    ptb.cpp)
add_library(styx::io ALIAS styx_io)
styx_engine_target(styx_io)
target_include_directories(styx_io PUBLIC "${PROJECT_SOURCE_DIR}/src")
# The generated validators (invariant 7) come with styx::proto.
target_link_libraries(styx_io PUBLIC styx::core styx::proto)
