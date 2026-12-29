cmake_minimum_required(VERSION 3.16)
project(tailwg C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(TAILWG_BUILD_TESTS "Build tailwg C unit tests" OFF)

add_library(tailwg STATIC
    src/tailwg_crypto.c
    src/tailwg_conf.c
    src/tailwg_protocol.c
    src/tailwg_tcp.c
)

target_include_directories(tailwg
    PUBLIC include
    PRIVATE src
)

if(MSVC)
    target_compile_options(tailwg PRIVATE /W3 /utf-8)
    target_compile_definitions(tailwg PRIVATE _CRT_SECURE_NO_WARNINGS WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
else()
    target_compile_options(tailwg PRIVATE -Wall -Wextra -Werror)
endif()

if(WIN32)
    target_link_libraries(tailwg PUBLIC ws2_32 bcrypt)
else()
    target_link_libraries(tailwg PUBLIC pthread)
endif()

if(TAILWG_BUILD_TESTS)
    enable_testing()

    add_executable(test_tailwg_crypto tests/test_tailwg_crypto.c)
    target_include_directories(test_tailwg_crypto PRIVATE include src)
    target_link_libraries(test_tailwg_crypto PRIVATE tailwg)
    if(MSVC)
        target_compile_options(test_tailwg_crypto PRIVATE /W3 /utf-8)
    endif()
    add_test(NAME test_tailwg_crypto COMMAND test_tailwg_crypto)

    add_executable(test_tailwg_protocol tests/test_tailwg_protocol.c)
    target_include_directories(test_tailwg_protocol PRIVATE include src)
    target_link_libraries(test_tailwg_protocol PRIVATE tailwg)
    if(MSVC)
        target_compile_options(test_tailwg_protocol PRIVATE /W3 /utf-8)
        target_compile_definitions(test_tailwg_protocol PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    add_test(NAME test_tailwg_protocol COMMAND test_tailwg_protocol)

    add_executable(test_tailwg_tcp tests/test_tailwg_tcp.c)
    target_include_directories(test_tailwg_tcp PRIVATE include src)
    target_link_libraries(test_tailwg_tcp PRIVATE tailwg)
    if(MSVC)
        target_compile_options(test_tailwg_tcp PRIVATE /W3 /utf-8)
    endif()
    add_test(NAME test_tailwg_tcp COMMAND test_tailwg_tcp)
endif()
