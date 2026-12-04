// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

// libFuzzer target for the stdio path: any bytes as one JSON-RPC
// message. JsonValue::parse may refuse the input, but what it accepts
// must serialise and re-parse to the same text; McpServer::handle_json
// must answer every input with a response (or nothing, for a
// notification) and never throw.

#include "support.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <string>
#include <string_view>

namespace {

void check_round_trip(std::string_view input) {
    passmcp::JsonValue value;
    try {
        value = passmcp::JsonValue::parse(input);
    } catch (const std::exception&) {
        return; // refusing malformed input is the contract
    }
    const std::string once = value.dump();
    if (passmcp::JsonValue::parse(once).dump() != once) std::abort();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view input(reinterpret_cast<const char*>(data), size);
    check_round_trip(input);
    (void)passmcp::fuzz::server().handle_json(input);
    return 0;
}
