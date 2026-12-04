// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

#ifndef PASSMCP_CATALOG_INTERNAL_HPP
#define PASSMCP_CATALOG_INTERNAL_HPP

#include <passmcp/server.hpp>

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace passmcp::detail {

[[nodiscard]] std::string trim_ascii(std::string_view sv);
[[nodiscard]] std::optional<std::string> validate_tool_args(const JsonValue& schema, const JsonValue& args);
[[nodiscard]] std::optional<std::string> validate_prompt_args(
    const std::vector<PromptArgument>& declared, const JsonValue& args);

/**
 * 2026-07-28 request metadata check: returns the reason a request whose
 * params._meta lacks io.modelcontextprotocol/protocolVersion or
 * io.modelcontextprotocol/clientCapabilities must be refused with -32602.
 */
[[nodiscard]] std::optional<std::string> request_meta_error(const JsonValue& params);

/**
 * True when params._meta carries either 2026-07-28 key. A request with
 * neither is legacy traffic, served only after a legacy initialize.
 */
[[nodiscard]] bool has_request_meta(const JsonValue& params);

/** The io.modelcontextprotocol/protocolVersion in params._meta, if it is a string. */
[[nodiscard]] std::optional<std::string> request_meta_version(const JsonValue& params);

} // namespace passmcp::detail

#endif // PASSMCP_CATALOG_INTERNAL_HPP
