// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

// libFuzzer target for the Streamable HTTP path: any bytes as one raw
// HTTP/1.1 request to HttpServerProcessor::handle_wire, with sessions on
// so the session branches are reachable. Only parse_http_request may
// refuse bytes that are not an HTTP/1.1 request (std::invalid_argument);
// handle must answer everything it is given, so any exception it lets out
// is a crash, and its response must read back through parse_http_response.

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
    passmcp::HttpRequest request;
    try {
        request = passmcp::parse_http_request(input);
    } catch (const std::invalid_argument&) {
        return 0; // a malformed request line or header
    }
    const std::string wire = passmcp::serialize_http_response(processor.handle(request));
    (void)passmcp::parse_http_response(wire);
    return 0;
}
