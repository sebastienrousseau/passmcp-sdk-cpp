<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Development

Local equivalents of every CI gate for `passmcp-sdk-cpp` (C++20 / CMake 3.24+).

The SDK links OpenSSL's libcrypto, 3.0 or later
([ADR 0003](docs/adr/0003-openssl-libcrypto-for-sha2.md)): `libssl-dev` on
Debian and Ubuntu, `openssl@3` from Homebrew on macOS, where the Makefile
passes its prefix to CMake as `OPENSSL_ROOT_DIR`.

## Gates

| Gate | Command |
|---|---|
| Full check suite | `make check` |
| Unit & conformance tests | `make test` |
| Linter / static analysis | `make lint` |
| REUSE / SPDX compliance | `reuse lint` |
| Ecosystem manifest check | `make family` |
| Lockstep version check | `make lockstep` |
| Runnable example | `make example` |
| libFuzzer, 30 s per target | `make fuzz` (clang with libFuzzer; on macOS `FUZZ_CXX=$(brew --prefix llvm)/bin/clang++`) |

`make check` builds the fuzz targets in `fuzz/` with a replay `main` and runs
their seed corpus under `ctest`, so a compiler without libFuzzer still checks
them.

In CI, ClusterFuzzLite (`.clusterfuzzlite/`, `.github/workflows/cflite_pr.yml`)
builds the same targets in OSS-Fuzz's base image and fuzzes each pull request
into `main` for 300 seconds under ASan and UBSan. The image builds OpenSSL
3.5.10 from its release tarball, pinned by SHA-256 in `.clusterfuzzlite/Dockerfile`,
under the same sanitizer; a new 3.5.x release moves that pin by hand. To reproduce its build locally (Docker, `linux/amd64`):
`docker build --platform linux/amd64 -t passmcp-cpp-cfl -f .clusterfuzzlite/Dockerfile .`
then `docker run --rm --platform linux/amd64 -e SANITIZER=address -e FUZZING_ENGINE=libfuzzer -e FUZZING_LANGUAGE=c++ -e ARCHITECTURE=x86_64 passmcp-cpp-cfl compile`.
