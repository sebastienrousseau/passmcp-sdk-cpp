<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

All notable changes to passmcp-sdk-cpp are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions are
[Semantic Versioning](https://semver.org/) shaped.

**This repository carries passmcp's version.** It is in lockstep with
[passmcp](https://github.com/sebastienrousseau/passmcp) ([ADR 0013](https://github.com/sebastienrousseau/passmcp/blob/main/docs/adr/0013-language-sdks-are-apache-satellites.md)):
it starts at `Status: Unreleased` on `feat/v0.0.10` and joins the family
release stream with its first signed tag.

## [Unreleased]

### Security

- **Session IDs and PKCE verifiers come only from the OS random source**
  ([GHSA-rmqf-2j8p-8rrr](https://github.com/sebastienrousseau/passmcp-sdk-cpp/security/advisories/GHSA-rmqf-2j8p-8rrr)).
  With sessions on, `Mcp-Session-Id` values were SHA-256 of the server
  name and a counter, so anyone knowing the name could compute them; they
  now carry 128 bits from `/dev/urandom` (`BCryptGenRandom` on Windows).
  `generate_pkce_verifier` no longer falls back to `std::random_device`.
  Where no OS source is reachable, `initialize` with sessions on answers
  `500` and `generate_pkce_verifier` throws. Affects 0.0.10.
- **A request can no longer throw out of `HttpServerProcessor::handle`**
  ([GHSA-w8hw-2qp9-v5cm](https://github.com/sebastienrousseau/passmcp-sdk-cpp/security/advisories/GHSA-w8hw-2qp9-v5cm)).
  A body whose `method`, or `params.name` under an `MCP-Name` header, was
  not a string threw `std::invalid_argument`, ending any application that
  did not catch it. Such fields are now read only when they are strings,
  `handle` answers `500`/`-32603` for anything thrown beneath it (a bearer
  validator included), and `handle_json` answers `-32603` when a resource
  reader or prompt renderer throws, without echoing the exception text.
  Affects 0.0.10.

## [0.0.10] - 2026-11-13

### Added

- **Initial C++20 MCP client and server core (`passmcp::sdk`)** covering MCP
  revisions `2025-06-18`, `2025-11-25`, and `2026-07-28`: capability-gated
  JSON-RPC 2.0 dispatch (`initialize`, `ping`, stateless `server/discover` with
  `_meta["io.modelcontextprotocol/serverInfo"]`, `tools/list`, `tools/call`,
  `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`,
  `prompts/get`), JSON Schema argument validation (`-32602`), `structuredContent`
  tool output, SEP-2164 unknown-resource errors (`-32602` with `error.data.uri` on
  `2026-07-28`), SEP-2549 list cache hints (`ttlMs` and `cacheScope`), strict HTTP
  `Origin` validation, and read-only-by-default client tool execution policy
  (`readOnlyHint: true`).
- **Stdio and Streamable HTTP transports** (`serve_stdio`, `StdioTransport` over
  in-memory streams and POSIX child processes, `HttpServerProcessor` with HTTP/1.1
  wire parser/serializer, `2026-07-28` mirrored header `-32020` checks, `404`
  stateless unknown-method status, `Mcp-Session-Id` management, and `HttpTransport`)
  plus the runnable `stdio_server` reference server target.
- **OAuth 2.1 + PKCE + metadata discovery (`oauth.hpp`)** covering RFC 7636 `S256`
  PKCE verifier generation and verification, `WWW-Authenticate` Bearer challenge
  building/parsing, RFC 9728 Protected Resource Metadata URL derivation and strict
  `resource` binding validation, and RFC 8414 Authorization Server Metadata HTTPS
  + `S256` validation.
- **Offline `passmcp` attestation verifier** for `https://in-toto.io/Statement/v1`
  statements carrying `https://satellion.com/attestation/mcp-evaluation/v1`,
  recomputing SHA-256 and SHA-512 over the canonical target descriptor
  (`transport + "\n" + trim(endpoint)`) and verifying verdict counts, rubric
  presence, `covers(transport, endpoint)`, and `verdict_for(check_id)` against
  `passmcp-reporting`'s fixture.
