list(APPEND SOURCE
    Subscription.c
    testlist.c)

add_executable(wecapi_apitest ${SOURCE})
set_module_type(wecapi_apitest win32cui)
add_importlibs(wecapi_apitest wecapi advapi32 msvcrt kernel32)
add_rostests_file(TARGET wecapi_apitest)
