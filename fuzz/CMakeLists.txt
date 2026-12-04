# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# Fuzz targets for the two parsers that read untrusted bytes: JSON-RPC
# messages (JsonValue::parse and McpServer::handle_json, the stdio path)
# and raw HTTP/1.1 requests (HttpServerProcessor::handle_wire). Built
# with PASSMCP_SDK_BUILD_FUZZERS=ON. The libfuzzer engine needs clang's
# -fsanitize=fuzzer; the standalone engine links a replay main instead,
# for compilers without libFuzzer, and is what `make check` uses.

set(PASSMCP_SDK_FUZZ_ENGINE "standalone"
    CACHE STRING "libfuzzer (clang -fsanitize=fuzzer) or standalone (replays files)")
set_property(CACHE PASSMCP_SDK_FUZZ_ENGINE PROPERTY STRINGS libfuzzer standalone)

if(PASSMCP_SDK_FUZZ_ENGINE STREQUAL "libfuzzer")
  target_compile_options(passmcp_sdk PRIVATE -fsanitize=fuzzer-no-link)
elseif(NOT PASSMCP_SDK_FUZZ_ENGINE STREQUAL "standalone")
  message(FATAL_ERROR "PASSMCP_SDK_FUZZ_ENGINE must be libfuzzer or standalone")
endif()

foreach(name json http)
  set(target passmcp_fuzz_${name})
  add_executable(${target} ${name}_fuzzer.cpp)
  target_link_libraries(${target} PRIVATE passmcp::sdk)
  if(PASSMCP_SDK_FUZZ_ENGINE STREQUAL "libfuzzer")
    target_compile_options(${target} PRIVATE -fsanitize=fuzzer)
    target_link_options(${target} PRIVATE -fsanitize=fuzzer)
    set(replay ${target} -runs=0 ${CMAKE_CURRENT_SOURCE_DIR}/corpus/${name})
  else()
    target_sources(${target} PRIVATE standalone_main.cpp)
    set(replay ${CMAKE_COMMAND} -DFUZZER=$<TARGET_FILE:${target}>
               -DCORPUS=${CMAKE_CURRENT_SOURCE_DIR}/corpus/${name}
               -P ${CMAKE_CURRENT_SOURCE_DIR}/replay.cmake)
  endif()
  # The seed corpus doubles as a regression test under ctest.
  add_test(NAME passmcp_fuzz_${name}_seed_corpus COMMAND ${replay})
endforeach()
