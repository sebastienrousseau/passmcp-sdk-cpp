// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

#ifndef PASSMCP_OSRAND_HPP
#define PASSMCP_OSRAND_HPP

#include <cstddef>
#include <cstdint>
#include <string>

namespace passmcp::detail {

/**
 * Fills `buf` with `len` bytes from the operating system's random source
 * (`/dev/urandom`, or `BCryptGenRandom` on Windows). Throws
 * `std::runtime_error` rather than fall back to a weaker generator: a session
 * ID or PKCE verifier must never be guessable.
 */
void fill_os_random(std::uint8_t* buf, std::size_t len);

/** Returns `n` bytes of operating-system randomness, hex-encoded. */
[[nodiscard]] std::string os_random_hex(std::size_t n);

} // namespace passmcp::detail

#endif // PASSMCP_OSRAND_HPP
