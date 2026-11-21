# Convert binary file to C array
file(READ "${INPUT}" HEX_DATA HEX)
string(REGEX MATCHALL ".." HEX_BYTES "${HEX_DATA}")
set(C_BYTES "")
foreach(BYTE ${HEX_BYTES})
    string(APPEND C_BYTES "0x${BYTE}, ")
endforeach()
file(WRITE "${OUTPUT}" "static const uint8_t BOOT_PUBKEY[32] = { ${C_BYTES} };\n")
