# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.24)

project(passmcp_sdk VERSION 0.0.11 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PASSMCP_SDK_BUILD_FUZZERS "Build the fuzz targets in fuzz/" OFF)

if(MSVC)
  add_compile_options(/W4 /WX)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

add_library(passmcp_sdk STATIC
  src/sha2.cpp
  src/json.cpp
  src/attestation.cpp
  src/catalog.cpp
  src/server.cpp
  src/client.cpp
  src/stdio.cpp
  src/oauth.cpp
  src/http.cpp
  src/osrand.cpp
)
add_library(passmcp::sdk ALIAS passmcp_sdk)
# SHA-256 and SHA-512 come from OpenSSL's libcrypto (src/sha2.cpp,
# docs/adr/0003-openssl-libcrypto-for-sha2.md). On macOS, point
# OPENSSL_ROOT_DIR at Homebrew's openssl@3; the Makefile does.
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
target_link_libraries(passmcp_sdk PRIVATE OpenSSL::Crypto)
if(WIN32)
  # BCryptGenRandom: the operating system's random source (src/osrand.cpp).
  target_link_libraries(passmcp_sdk PRIVATE bcrypt)
endif()

target_include_directories(passmcp_sdk
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

add_executable(quickstart examples/quickstart.cpp)
target_link_libraries(quickstart PRIVATE passmcp::sdk)
target_compile_definitions(quickstart PRIVATE
  PASSMCP_DEFAULT_STATEMENT_PATH="${CMAKE_CURRENT_SOURCE_DIR}/testdata/statement.json"
)

add_executable(stdio_server examples/stdio_server.cpp)
target_link_libraries(stdio_server PRIVATE passmcp::sdk)

enable_testing()

add_executable(sdk_test tests/sdk_test.cpp)
target_link_libraries(sdk_test PRIVATE passmcp::sdk)
target_compile_definitions(sdk_test PRIVATE
  PASSMCP_TESTDATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata"
)

add_executable(phase2_test tests/phase2_test.cpp)
target_link_libraries(phase2_test PRIVATE passmcp::sdk)
add_dependencies(phase2_test stdio_server)
target_compile_definitions(phase2_test PRIVATE
  PASSMCP_STDIO_SERVER_BIN="$<TARGET_FILE:stdio_server>"
)

add_test(NAME passmcp_sdk_test COMMAND sdk_test)
add_test(NAME passmcp_phase2_test COMMAND phase2_test)

# Under an OpenSSL configuration that activates only the null provider,
# libcrypto offers no digest, and the SHA-2 functions must throw rather
# than return a value.
add_executable(sha2_unavailable_test tests/sha2_unavailable_test.cpp)
target_link_libraries(sha2_unavailable_test PRIVATE passmcp::sdk)
add_test(NAME passmcp_sha2_unavailable_test COMMAND sha2_unavailable_test)
set_tests_properties(passmcp_sha2_unavailable_test PROPERTIES
  ENVIRONMENT "OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/testdata/openssl-null-provider.cnf"
)

if(PASSMCP_SDK_BUILD_FUZZERS)
  add_subdirectory(fuzz)
endif()

include(GNUInstallDirs)
install(TARGETS passmcp_sdk
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/passmcp
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
