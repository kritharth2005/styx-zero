# The styx-engine program (feature 2). It contains no test hooks and uses
# only the system random source (docs/ENGINEERING.md, invariant 11); the release-audit
# tests (tests/release/) check the built binary, and cmake/StyxEngineGuards.cmake
# refuses a configuration that links test code into it.
add_executable(styx-engine main.cpp)
styx_engine_target(styx-engine)
target_link_libraries(styx-engine PRIVATE styx::engine)
