<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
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

- **SHA-256 and SHA-512 come from OpenSSL's libcrypto.** The SDK no
  longer computes them with its own code: `sha256_bytes`, `sha256_hex` and
  `sha512_hex` call `EVP_Digest`, with the same signatures and results (they
  matched the old code on 21,101 random inputs). Attestation verification
  and the PKCE `S256` challenge use them. They throw `std::runtime_error`
  when libcrypto cannot compute the digest, so both fail closed
  ([ADR 0003](docs/adr/0003-openssl-libcrypto-for-sha2.md)).

### Changed

- **Building needs OpenSSL 3.0 or later.** CMake requires `libcrypto` and
  links it to `passmcp::sdk`; CI installs `libssl-dev`, the Makefile finds
  Homebrew's `openssl@3` on macOS, and ClusterFuzzLite builds OpenSSL
  3.5.10 from a SHA-256-pinned tarball under the fuzzers' sanitizer.

## [0.0.11] - 2026-12-03

### Fixed

- **MCP `2026-07-28` request metadata**: `McpServer` rejects a request whose
  `params._meta` lacks `io.modelcontextprotocol/protocolVersion` or
  `io.modelcontextprotocol/clientCapabilities` with `-32602` (HTTP `400` from
  `HttpServerProcessor`); `server/discover` requires both. `McpClient` now
  sends both keys on every `2026-07-28` request.
- **Legacy semantics only after `initialize`**: a `2026-07-28` server no
  longer serves a request without `_meta` as older-revision traffic. As the
  revision's backward-compatibility rules require of a dual-era server, only
  a client that opens with `initialize` gets legacy semantics: the server
  negotiates the handshake revision it asked for (`2025-11-25` when it asked
  for one this server does not serve) and serves bare requests on that
  connection. Any other bare request gets `-32602`. `McpServer::Connection`
  carries that state; `serve_stdio` keeps one per stream.
- **`MCP-Protocol-Version` on Streamable HTTP**: `HttpServerProcessor`
  answers a `2026-07-28` server's POST without the header with `400` and
  `-32020` (only a bare legacy `initialize` may omit it), an unsupported
  version with `400` and `-32022` listing `data.supported` and
  `data.requested`, and a header that disagrees with `_meta`'s
  `protocolVersion` with `400` and `-32020`. A handshake revision in the
  header serves the request with legacy semantics.
- **Doubles round-trip exactly**: `JsonValue::dump` wrote doubles with six
  significant digits, so `0.1234567` became `0.123457`, and wrote `-0.0` as
  `-0`, which reads back as the integer `0`. It now writes the shortest text
  that reads back as the same double (`std::to_chars`) and keeps negative
  zero as `-0.0`. ClusterFuzzLite found the `-0.0` case on its first run.
- **`resultType` on every result**: `2026-07-28` results carry
  `resultType: "complete"` (`server/discover` previously answered the undefined
  value `"discover"`) and `_meta["io.modelcontextprotocol/serverInfo"]`.
- **SEP-2549 on `resources/read`**: `ttlMs` and `cacheScope` are emitted on
  `resources/read` results, as they already were on list results.

### Added

- **RFC 9207 issuer identification**: `AuthorizationServerMetadata` records
  `authorization_response_iss_parameter_supported`, and
  `verify_authorization_response_issuer` compares a redirect's `iss` with the
  issuer by exact string comparison, rejecting a missing `iss` when the server
  advertised support.
- **libFuzzer targets**: `fuzz/` fuzzes `JsonValue::parse` with
  `McpServer::handle_json` (the stdio path) and
  `HttpServerProcessor::handle_wire` (the HTTP path); `make fuzz` runs them
  under ASan and UBSan, and `make check` replays their seed corpus.
- **ClusterFuzzLite**: CI builds the libFuzzer targets in OSS-Fuzz's
  base image (`.clusterfuzzlite/`) and fuzzes the code each pull request
  changes for 300 seconds under AddressSanitizer and
  UndefinedBehaviorSanitizer (`.github/workflows/cflite_pr.yml`). The
  actions and the image digest are pinned and tracked by Dependabot;
  ADR 0002 records their approval.
- **Release provenance**: each GitHub release attaches the source archive and
  its SLSA build provenance (`passmcp-sdk-cpp-<version>.tar.gz.intoto.jsonl`);
  verify with `gh attestation verify <archive> --owner sebastienrousseau`.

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
