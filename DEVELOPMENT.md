<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Development

Local equivalents of every CI gate for `passmcp-sdk-cpp` (C++20 / CMake 3.24+).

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
that touches `src/`, `include/` or `fuzz/` for 300 seconds under ASan and
UBSan. To reproduce its build locally (Docker, `linux/amd64`):
`docker build --platform linux/amd64 -t passmcp-cpp-cfl -f .clusterfuzzlite/Dockerfile .`
then `docker run --rm --platform linux/amd64 -e SANITIZER=address -e FUZZING_ENGINE=libfuzzer -e ARCHITECTURE=x86_64 passmcp-cpp-cfl compile`.
