// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

#ifndef PASSMCP_FUZZ_SUPPORT_HPP
#define PASSMCP_FUZZ_SUPPORT_HPP

#include <passmcp/json.hpp>
#include <passmcp/server.hpp>

#include <string>

namespace passmcp::fuzz {

// One server with a tool, a resource and a prompt, so every capability
// gate and every dispatch branch is reachable from fuzzed input. Built
// once: the fuzzers exercise request handling, not registration.
inline const McpServer& server() {
    static const McpServer srv = [] {
        McpServer s{"passmcp-fuzz", "0.0.0"};
        s.register_tool(ToolDescriptor::read_only("echo", "Echoes its arguments."),
                        [](const std::string& args) { return args; });
        s.register_resource("passmcp://fuzz/readme", "readme", "Readme", "A fixed resource.", "text/plain",
                            [](const std::string&) { return std::string{"fuzz"}; });
        s.register_prompt("summary", "Summary", "A fixed prompt.", {PromptArgument{"name", "A name", true}},
                          [](const JsonValue& args) { return "Summarise " + args.req_string("name"); });
        return s;
    }();
    return srv;
}

} // namespace passmcp::fuzz

#endif // PASSMCP_FUZZ_SUPPORT_HPP
