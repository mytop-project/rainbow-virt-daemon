cmake_minimum_required(VERSION 3.20)
project(rainbow_virt_daemon LANGUAGES C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
enable_testing()
add_compile_options(-Wall -Wextra -Wpedantic -Werror)

add_library(rvd STATIC src/version.c src/request.c src/reply.c src/caller.c src/policy.c src/server.c)
target_include_directories(rvd PUBLIC include)

add_executable(rainbow-virt-daemon src/main.c)
target_link_libraries(rainbow-virt-daemon rvd)

foreach(name version request policy server)
    add_executable(test_${name} tests/test_${name}.c)
    target_link_libraries(test_${name} rvd)
    add_test(NAME ${name} COMMAND test_${name})
endforeach()
