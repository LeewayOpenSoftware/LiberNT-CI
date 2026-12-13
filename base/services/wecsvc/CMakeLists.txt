spec2def(wecsvc.dll wecsvc.spec)

list(APPEND SOURCE
    wecsvc.c
    ${CMAKE_CURRENT_BINARY_DIR}/wecsvc.def)

add_library(wecsvc MODULE ${SOURCE})
set_module_type(wecsvc win32dll UNICODE)
add_importlibs(wecsvc advapi32 msvcrt kernel32 ntdll)
add_cd_file(TARGET wecsvc DESTINATION reactos/system32 FOR all)
