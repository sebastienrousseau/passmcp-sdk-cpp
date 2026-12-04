// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

#include "osrand.hpp"

#include <stdexcept>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#else
#include <fstream>
#endif

namespace passmcp::detail {

#if defined(_WIN32)
void fill_os_random(std::uint8_t* buf, std::size_t len) {
    if (len > 0xffffffffU ||
        !BCRYPT_SUCCESS(BCryptGenRandom(nullptr, buf, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        throw std::runtime_error("no operating-system random source: BCryptGenRandom failed");
    }
}
#else
void fill_os_random(std::uint8_t* buf, std::size_t len) {
    std::ifstream urandom("/dev/urandom", std::ios::in | std::ios::binary);
    urandom.read(reinterpret_cast<char*>(buf), static_cast<std::streamsize>(len));
    if (!urandom || static_cast<std::size_t>(urandom.gcount()) != len) {
        throw std::runtime_error("no operating-system random source: cannot read /dev/urandom");
    }
}
#endif

std::string os_random_hex(std::size_t n) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::vector<std::uint8_t> raw(n);
    fill_os_random(raw.data(), raw.size());
    std::string out;
    out.reserve(n * 2);
    for (std::uint8_t b : raw) {
        out.push_back(kHex[b >> 4U]);
        out.push_back(kHex[b & 0x0fU]);
    }
    return out;
}

} // namespace passmcp::detail
