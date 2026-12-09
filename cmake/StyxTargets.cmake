# Per-target settings for code written in this repository. Vendored and
# generated code does not use these: its warnings are upstream's to fix, and
# it is never edited here.

set(STYX_WARNING_FLAGS
    -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)

# Warnings and language level for any first-party target (engine, tests, fuzz).
function(styx_target_defaults target)
    target_compile_options(${target} PRIVATE ${STYX_WARNING_FLAGS})
    target_compile_features(${target} PUBLIC cxx_std_23)
endfunction()

# Engine code: as above, plus no exceptions (docs/ENGINEERING.md, "Errors").
function(styx_engine_target target)
    styx_target_defaults(${target})
    target_compile_options(${target} PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>)
endfunction()
