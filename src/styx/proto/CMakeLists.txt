# Generated validators (Wire.3d -> tools/regen/proto-validators.sh). Never
# edited; built without the first-party warning set, like HACL*.
add_library(styx_proto_generated STATIC
    generated/Wire.c
    generated/WireWrapper.c)
set_target_properties(styx_proto_generated PROPERTIES
    C_STANDARD 11
    POSITION_INDEPENDENT_CODE ON)
# SYSTEM: included from first-party C++, which must not see their warnings.
target_include_directories(styx_proto_generated SYSTEM PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/generated")

# styx::proto: constants and validated message views (feature 1 §1, §7).
add_library(styx_proto STATIC
    messages.cpp)
add_library(styx::proto ALIAS styx_proto)
styx_engine_target(styx_proto)
target_include_directories(styx_proto PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(styx_proto PUBLIC styx::core PRIVATE styx_proto_generated)
