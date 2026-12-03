# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# ClusterFuzzLite build image: OSS-Fuzz's base-builder (clang with
# libFuzzer and the sanitizers), pinned by digest. build.sh compiles the
# SDK and the fuzz targets with the compiler directly, so nothing else
# is installed.
FROM gcr.io/oss-fuzz-base/base-builder:v1@sha256:97c95b82b75d46f22d35fcc8f9d1d70e8bd410ba0f234b2575560e5f00749433
COPY . $SRC/passmcp-sdk-cpp
WORKDIR $SRC/passmcp-sdk-cpp
COPY .clusterfuzzlite/build.sh $SRC/
