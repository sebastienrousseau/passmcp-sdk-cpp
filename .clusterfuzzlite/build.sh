#!/bin/bash -eu
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# Builds the libFuzzer targets in fuzz/ for ClusterFuzzLite. The base
# image sets CXX, CXXFLAGS (sanitizer and coverage flags) and
# LIB_FUZZING_ENGINE. The library is compiled straight from src/ so the
# image needs no CMake; the source list matches CMakeLists.txt.

objs=()
for src in src/*.cpp; do
  obj="$WORK/$(basename "${src}" .cpp).o"
  $CXX $CXXFLAGS -std=c++20 -Iinclude -c "${src}" -o "${obj}"
  objs+=("${obj}")
done

for name in json http; do
  $CXX $CXXFLAGS -std=c++20 -Iinclude "fuzz/${name}_fuzzer.cpp" "${objs[@]}" \
    $LIB_FUZZING_ENGINE -o "$OUT/passmcp_fuzz_${name}"
  (cd "fuzz/corpus/${name}" && zip -q -r "$OUT/passmcp_fuzz_${name}_seed_corpus.zip" .)
done
