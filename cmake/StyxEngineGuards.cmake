# Feature 2 §10 (CF-2, CF-3) and docs/ENGINEERING.md invariant 11: the styx-engine
# program never links test code. Its link closure, followed through every
# library it links directly or transitively, must not contain the test-only
# libraries. Checked at the end of configuration, so it sees every target
# whichever directory defines it.

set(STYX_ENGINE_FORBIDDEN_LIBS styx_testing styx_test_hooks)

# Every target reachable from `target` through LINK_LIBRARIES and
# INTERFACE_LINK_LIBRARIES, aliases resolved to their real names.
function(styx_link_closure target out_var)
    set(seen "")
    set(queue "${target}")
    while(queue)
        list(POP_FRONT queue t)
        if(TARGET "${t}")
            get_target_property(real "${t}" ALIASED_TARGET)
            if(real)
                set(t "${real}")
            endif()
        endif()
        if("${t}" IN_LIST seen)
            continue()
        endif()
        list(APPEND seen "${t}")
        if(NOT TARGET "${t}")
            continue() # a plain library name or a link flag
        endif()
        foreach(prop LINK_LIBRARIES INTERFACE_LINK_LIBRARIES)
            get_target_property(libs "${t}" ${prop})
            if(NOT libs)
                continue()
            endif()
            foreach(lib IN LISTS libs)
                # target_link_libraries(PRIVATE) on a static library records
                # its dependencies as $<LINK_ONLY:dep>.
                string(REGEX REPLACE "^\\$<LINK_ONLY:(.*)>$" "\\1" lib "${lib}")
                if(lib MATCHES "^\\$<")
                    message(FATAL_ERROR "${t}: cannot check generator expression ${lib} "
                        "in the styx-engine link guard; extend cmake/StyxEngineGuards.cmake")
                endif()
                list(APPEND queue "${lib}")
            endforeach()
        endforeach()
    endwhile()
    set(${out_var} "${seen}" PARENT_SCOPE)
endfunction()

function(styx_check_engine_links)
    styx_link_closure(styx-engine closure)
    foreach(lib IN LISTS STYX_ENGINE_FORBIDDEN_LIBS)
        if(lib IN_LIST closure)
            message(FATAL_ERROR "styx-engine links the test-only library ${lib} "
                "(docs/ENGINEERING.md invariant 11; feature 2 §10). Link closure: ${closure}")
        endif()
    endforeach()
    list(LENGTH closure n)
    message(STATUS "styx-engine link guard: ${n} targets, no test-only library")
endfunction()
