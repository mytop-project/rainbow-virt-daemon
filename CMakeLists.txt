cmake_minimum_required(VERSION 3.20)
project(rainbow_virt_daemon LANGUAGES C)
set(CMAKE_BUILD_RPATH_USE_ORIGIN OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
enable_testing()
# Warnings fail the build in CI. Distribution builds add their own hardening flags, whose warnings change with each
# compiler, so the package turns RVD_WERROR off and keeps the warnings in its build log.
option(RVD_WERROR "Treat compiler warnings as errors" ON)
add_compile_options(-Wall -Wextra -Wpedantic)
if(RVD_WERROR)
  add_compile_options(-Werror)
endif()

# libvirt's C API, any release from 8.0 on (compatible range, not a pinned version).
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBVIRT REQUIRED IMPORTED_TARGET "libvirt >= 8.0")
find_package(Threads REQUIRED)
# OpenSSL's libcrypto for the audit log's SHA-256 chain, any 3.x or later.
pkg_check_modules(CRYPTO REQUIRED IMPORTED_TARGET "libcrypto >= 3.0")
# json-c for reading the compartment inventory, any release from 0.15 on.
pkg_check_modules(JSONC REQUIRED IMPORTED_TARGET "json-c >= 0.15")
# libxml2 for reading libvirt domain definitions, any release from 2.9 on.
pkg_check_modules(LIBXML REQUIRED IMPORTED_TARGET "libxml-2.0 >= 2.9")

# libvirt XML we did not write is read in Rust (tracker #1037 D-MAP3): rust/rvd-libvirt-xml, a shared library with a C
# ABI that the daemon links dynamically. Cargo builds it; its one dependency, roxmltree, comes from the distribution's
# crate registry in the package build.
find_program(CARGO cargo REQUIRED)
set(RVD_XML_DIR ${CMAKE_CURRENT_BINARY_DIR}/rust/release)
set(RVD_XML_SO ${RVD_XML_DIR}/librvd_libvirt_xml.so)
file(GLOB RVD_XML_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/rust/rvd-libvirt-xml/src/*.rs)
add_custom_command(
    OUTPUT ${RVD_XML_SO} ${RVD_XML_SO}.0
    COMMAND ${CARGO} build --release --manifest-path ${CMAKE_CURRENT_SOURCE_DIR}/rust/rvd-libvirt-xml/Cargo.toml
            --target-dir ${CMAKE_CURRENT_BINARY_DIR}/rust
    COMMAND ${CMAKE_COMMAND} -E create_symlink librvd_libvirt_xml.so ${RVD_XML_SO}.0
    DEPENDS ${RVD_XML_SOURCES} ${CMAKE_CURRENT_SOURCE_DIR}/rust/rvd-libvirt-xml/Cargo.toml
            ${CMAKE_CURRENT_SOURCE_DIR}/rust/rvd-libvirt-xml/build.rs
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "Building rvd-libvirt-xml with Cargo"
    VERBATIM)
add_custom_target(rvd_libvirt_xml_build ALL DEPENDS ${RVD_XML_SO})
add_library(rvd_libvirt_xml SHARED IMPORTED GLOBAL)
set_target_properties(rvd_libvirt_xml PROPERTIES IMPORTED_LOCATION ${RVD_XML_SO} IMPORTED_SONAME librvd_libvirt_xml.so.0)
add_dependencies(rvd_libvirt_xml rvd_libvirt_xml_build)
add_test(NAME rust_libvirt_xml COMMAND ${CARGO} test --release --manifest-path
         ${CMAKE_CURRENT_SOURCE_DIR}/rust/rvd-libvirt-xml/Cargo.toml --target-dir ${CMAKE_CURRENT_BINARY_DIR}/rust
         WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
set_tests_properties(rust_libvirt_xml PROPERTIES TIMEOUT 300)

add_library(rvd STATIC src/version.c src/request.c src/reply.c src/caller.c src/policy.c src/server.c src/events.c
            src/libvirt.c src/audit.c src/jobs.c src/compat.c src/inventory.c src/providers.c
            src/observe.c src/hostinfo.c src/libvirtcaps.c
            src/providersreport.c src/resources.c src/workers.c src/resourceplans.c src/clientverbs.c src/vmpreview.c src/vmdefine.c src/environments.c
            src/lifecycle.c)
target_include_directories(rvd PUBLIC include)
target_link_libraries(rvd PUBLIC PkgConfig::LIBVIRT PkgConfig::CRYPTO PkgConfig::JSONC PkgConfig::LIBXML Threads::Threads
                      rvd_libvirt_xml)
add_dependencies(rvd rvd_libvirt_xml_build)

add_executable(rainbow-virt-daemon src/main.c)
target_link_libraries(rainbow-virt-daemon rvd)
# The command-line verbs for people (J4e installs it as rainbow-virtd).
add_executable(rainbow-virtd-client src/client.c)
target_link_libraries(rainbow-virtd-client rvd)
# The identity helper (J4f), a system service the daemon asks about its callers.
add_executable(rainbow-virtd-identity src/identity.c)
target_link_libraries(rainbow-virtd-identity rvd)

foreach(name version request policy server events libvirt audit jobs inventory observe vmdefine environments)
    add_executable(test_${name} tests/test_${name}.c)
    target_link_libraries(test_${name} rvd)
    add_test(NAME ${name} COMMAND test_${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
endforeach()

add_executable(discovery_fixture tests/discovery_fixture.c)
target_link_libraries(discovery_fixture rvd)
find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_test(NAME discovery COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/discovery.py
         $<TARGET_FILE:rainbow-virt-daemon> $<TARGET_FILE:discovery_fixture>)
set_tests_properties(discovery PROPERTIES TIMEOUT 15)
add_test(NAME framed COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/framed.py
         $<TARGET_FILE:rainbow-virt-daemon>)
set_tests_properties(framed PROPERTIES TIMEOUT 30)
