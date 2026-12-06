# tools/alloc-guard (feature 2 §13): an LD_PRELOAD allocation counter for
# the netns tests. Test-only: never linked into an engine binary.
add_library(styx_alloc_guard SHARED alloc_guard.cpp)
target_compile_features(styx_alloc_guard PRIVATE cxx_std_23)
target_link_libraries(styx_alloc_guard PRIVATE ${CMAKE_DL_LIBS})
set_target_properties(styx_alloc_guard PROPERTIES OUTPUT_NAME styx-alloc-guard)
