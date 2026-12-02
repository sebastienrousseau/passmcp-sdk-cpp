// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com>
// SPDX-License-Identifier: Apache-2.0

// libFuzzer target for the Streamable HTTP path: any bytes as one raw
// HTTP/1.1 request to HttpServerProcessor::handle_wire, with sessions on
// so the session branches are reachable. A malformed request may be
// refused with std::invalid_argument; anything else must produce a
// response that parse_http_response reads back.

#include "support.hpp"

#include <passmcp/http.hpp>

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    passmcp::HttpServerProcessor processor{passmcp::fuzz::server()};
    processor.enable_sessions(true);
    std::string wire;
    try {
        wire = processor.handle_wire(input);
    } catch (const std::invalid_argument&) {
        return 0; // a malformed request line or header
    }
    (void)passmcp::parse_http_response(wire);
    return 0;
}
