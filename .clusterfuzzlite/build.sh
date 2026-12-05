#!/bin/bash -eu
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# Builds the libFuzzer targets in fuzz/ for ClusterFuzzLite. The base
# image sets CC, CXX, CFLAGS, CXXFLAGS (sanitizer and coverage flags) and
# LIB_FUZZING_ENGINE. The library is compiled straight from src/ so the
# image needs no CMake; the source list matches CMakeLists.txt.

# libcrypto, static and built with the fuzz targets' sanitizer, from the
# source the Dockerfile pinned. Assembly is off so the sanitizers see
# every access; alignment checks are off because OpenSSL's portable code
# reads unaligned words on purpose, as OSS-Fuzz's own OpenSSL build does.
ossl="$WORK/openssl"
(
  cd "$SRC/openssl"
  ./Configure --prefix="${ossl}" --libdir=lib no-shared no-asm no-tests \
    no-docs no-module no-dso no-engine $CFLAGS -fno-sanitize=alignment
  make -j"$(nproc)" build_libs >/dev/null
  make install_dev >/dev/null
)

objs=()
for src in src/*.cpp; do
  obj="$WORK/$(basename "${src}" .cpp).o"
  $CXX $CXXFLAGS -std=c++20 -Iinclude -I"${ossl}/include" -c "${src}" -o "${obj}"
  objs+=("${obj}")
done

for name in json http; do
  $CXX $CXXFLAGS -std=c++20 -Iinclude "fuzz/${name}_fuzzer.cpp" "${objs[@]}" \
    "${ossl}/lib/libcrypto.a" -lpthread -ldl \
    $LIB_FUZZING_ENGINE -o "$OUT/passmcp_fuzz_${name}"
  (cd "fuzz/corpus/${name}" && zip -q -r "$OUT/passmcp_fuzz_${name}_seed_corpus.zip" .)
done
