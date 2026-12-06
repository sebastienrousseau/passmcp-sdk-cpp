<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 0003 - SHA-2 from OpenSSL's libcrypto, not from our own code

**Status:** Accepted · **Date:** 2026-12-05

## Context

Up to 0.0.11 the SDK computed SHA-256 and SHA-512 with its own
implementation in `src/sha2.cpp`. Two security checks depend on those
digests: attestation verification recomputes the target descriptor's
SHA-256 and SHA-512, and the OAuth client derives the PKCE `S256`
challenge from SHA-256. The portfolio's rule is never to write our own
cryptography: cryptographic primitives come from a vetted, audited
library. The OpenSSF Best Practices criterion `crypto_call` asks the
same, and the SDK's entry answered it "Unmet".

## Decision

The maintainer approved a cryptography library on 2026-12-05 and asked
for the best maintained and most secure one. The SDK now links **OpenSSL's
libcrypto, version 3.0 or later**, and computes both digests with
`EVP_Digest` over `EVP_sha256()` and `EVP_sha512()`. It uses nothing else
from OpenSSL: no TLS, no X.509, no ASN.1 parsing.

Why OpenSSL:

- It is the system cryptography library on the Linux distributions the SDK
  builds on, so on Linux the SDK adds no package a deployment does not
  already have. The distribution's security archive patches it.
- The 3.5 line is a long-term-support release, supported until
  2030-04-08 (OpenSSL's release strategy). The SDK requires only 3.0, so
  it builds against what a distribution ships.
- `EVP_Digest` has been part of OpenSSL's stable public API since long
  before 3.0.

Alternatives considered:

- **Keep our own implementation.** Rejected: it is the rule this decision
  enforces.
- **libsodium.** It offers SHA-256 and SHA-512 as well, but it is not the
  system cryptography library on those distributions, so it would be a
  second library to install and patch beside the OpenSSL already there.
- **BoringSSL.** Its README says it is not intended for general use and
  that Google does not recommend third parties depend on it.
- **The operating system's own APIs** (CommonCrypto on macOS, CNG on
  Windows). Linux has none, so OpenSSL would still be needed there, and
  three code paths would each need their own tests.

## Consequences

- Building the SDK needs OpenSSL 3.0 or later with its headers:
  `libssl-dev` on Debian and Ubuntu, `openssl-devel` on Fedora, Homebrew's
  `openssl@3` on macOS (the Makefile finds it), vcpkg's `openssl` on
  Windows. CMake's `find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)`
  fails the configure step when it is missing.
- A project that links the installed static library links `libcrypto`
  too. In a CMake build that adds this repository with `add_subdirectory`,
  `passmcp::sdk` carries the dependency itself.
- `sha256_bytes`, `sha256_hex` and `sha512_hex` keep their signatures and
  results: the new code matched the old on 21,101 random inputs, including
  every length from 0 to 1,100 bytes. They now throw `std::runtime_error`
  when libcrypto cannot compute the digest, for example under an
  `OPENSSL_CONF` that activates no provider offering it. Attestation
  verification and the PKCE challenge fail closed in that case rather than
  compare against a value that is not a digest.
  `tests/sha2_unavailable_test.cpp` runs under such a configuration.
- CI installs `libssl-dev` from Ubuntu's archive. ClusterFuzzLite builds
  OpenSSL 3.5.10 from its release tarball, pinned by SHA-256 in
  `.clusterfuzzlite/Dockerfile` (the hash matched both the GitHub release's
  `.sha256` file and openssl.org's), under the same sanitizer as the fuzz
  targets.
- Dependabot cannot track a system library or a tarball pin. A new 3.5.x
  release moves the Dockerfile's `OPENSSL_VERSION` and `OPENSSL_SHA256` by
  hand, with the hash checked against both sources again.
- The approval covers OpenSSL's libcrypto only. Any other library still
  needs its own approval.
