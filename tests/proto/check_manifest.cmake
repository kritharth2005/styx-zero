# Fails if src/styx/proto/Wire.3d changed without regenerating the validators
# (tools/regen/proto-validators.sh writes the hash into MANIFEST).
file(SHA256 "${SRC}/src/styx/proto/Wire.3d" actual)
file(STRINGS "${SRC}/src/styx/proto/generated/MANIFEST" line REGEX "^source_sha256:")
string(REGEX REPLACE "^source_sha256: *" "" recorded "${line}")
if(NOT actual STREQUAL recorded)
    message(FATAL_ERROR "Wire.3d (sha256 ${actual}) does not match the generated validators "
                        "(MANIFEST: ${recorded}); run tools/regen/proto-validators.sh")
endif()
