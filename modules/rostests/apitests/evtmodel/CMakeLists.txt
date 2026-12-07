# Event Viewer model (base/applications/mscutils/evtmodel): tree, filters, records,
# log properties, clear, export and custom views, read back on a disposable channel.

set(_evtmodel ${REACTOS_SOURCE_DIR}/base/applications/mscutils/evtmodel)

list(APPEND SOURCE
    model.cpp
    ${_evtmodel}/evtmodel.cpp
    testlist.c)

add_executable(evtmodel_apitest ${SOURCE})
set_property(TARGET evtmodel_apitest PROPERTY CXX_STANDARD 20)
set_property(TARGET evtmodel_apitest PROPERTY CXX_STANDARD_REQUIRED ON)
set_target_cpp_properties(evtmodel_apitest WITH_EXCEPTIONS)
target_compile_definitions(evtmodel_apitest PRIVATE $<$<COMPILE_LANGUAGE:CXX>:NOMINMAX> WIN32_LEAN_AND_MEAN)
target_include_directories(evtmodel_apitest PRIVATE ${_evtmodel})
target_link_libraries(evtmodel_apitest wine cppstl cpprt)
set_module_type(evtmodel_apitest win32cui)
add_importlibs(evtmodel_apitest wevtapi advapi32 user32 msvcrt kernel32 ntdll)
add_dependencies(evtmodel_apitest psdk)
add_rostests_file(TARGET evtmodel_apitest)
