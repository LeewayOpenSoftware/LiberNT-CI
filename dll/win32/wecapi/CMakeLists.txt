spec2def(wecapi.dll wecapi.spec ADD_IMPORTLIB)

list(APPEND SOURCE
    wecapi.c
    ${CMAKE_CURRENT_BINARY_DIR}/wecapi.def)

add_library(wecapi MODULE ${SOURCE})
set_module_type(wecapi win32dll UNICODE)
add_importlibs(wecapi advapi32 msvcrt kernel32 ntdll)
add_cd_file(TARGET wecapi DESTINATION reactos/system32 FOR all)
