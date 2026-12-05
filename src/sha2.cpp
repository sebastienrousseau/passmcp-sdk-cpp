// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

// SHA-256 and SHA-512 come from OpenSSL's libcrypto, never from code of
// our own (docs/adr/0003-openssl-libcrypto-for-sha2.md).

#include <passmcp/sha2.hpp>

#include <openssl/evp.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace passmcp {
namespace {

template <std::size_t N>
std::array<std::uint8_t, N> digest(std::string_view input, const EVP_MD* md, const char* name) {
    std::array<std::uint8_t, N> out{};
    unsigned int len = 0;
    if (md == nullptr || EVP_Digest(input.data(), input.size(), out.data(), &len, md, nullptr) != 1 ||
        len != N) {
        throw std::runtime_error(std::string("sha2: OpenSSL could not compute ") + name);
    }
    return out;
}

std::string hex(const std::uint8_t* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[data[i] >> 4U]);
        out.push_back(kHex[data[i] & 0x0fU]);
    }
    return out;
}

} // namespace

std::array<std::uint8_t, 32> sha256_bytes(std::string_view input) {
    return digest<32>(input, EVP_sha256(), "SHA-256");
}

std::string sha256_hex(std::string_view input) {
    auto bytes = sha256_bytes(input);
    return hex(bytes.data(), bytes.size());
}

std::string sha512_hex(std::string_view input) {
    auto bytes = digest<64>(input, EVP_sha512(), "SHA-512");
    return hex(bytes.data(), bytes.size());
}

} // namespace passmcp
