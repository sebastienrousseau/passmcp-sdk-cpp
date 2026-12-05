// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

// Runs under testdata/openssl-null-provider.cnf (CMakeLists.txt sets
// OPENSSL_CONF), so libcrypto offers no digest. Every SHA-2 function, and
// the PKCE challenge built on SHA-256, must throw instead of returning a
// value that is not a digest.

#include <passmcp/oauth.hpp>
#include <passmcp/sha2.hpp>

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

template <typename Fn>
void expect_runtime_error(Fn&& fn, const std::string& label) {
    try {
        (void)fn();
    } catch (const std::runtime_error&) {
        return;
    }
    throw std::logic_error("expected std::runtime_error from " + label);
}

} // namespace

int main() {
    expect_runtime_error([] { return passmcp::sha256_bytes("abc"); }, "sha256_bytes");
    expect_runtime_error([] { return passmcp::sha256_hex("abc"); }, "sha256_hex");
    expect_runtime_error([] { return passmcp::sha512_hex("abc"); }, "sha512_hex");
    expect_runtime_error(
        [] { return passmcp::compute_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); },
        "compute_s256_challenge");
    std::cout << "passmcp-sdk-cpp: SHA-2 fails closed without a digest provider\n";
    return 0;
}
