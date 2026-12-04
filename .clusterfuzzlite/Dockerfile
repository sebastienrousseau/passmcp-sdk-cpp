# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# ClusterFuzzLite build image: OSS-Fuzz's base-builder (clang with
# libFuzzer and the sanitizers), pinned by digest. build.sh compiles the
# SDK and the fuzz targets with the compiler directly, so nothing else
# is installed.
FROM gcr.io/oss-fuzz-base/base-builder:v1@sha256:776070a6a2331b61aa17e6951ba7318be1a1a3df9f3c3228e83151b06a0cc7dd
COPY . $SRC/passmcp-sdk-cpp
WORKDIR $SRC/passmcp-sdk-cpp
COPY .clusterfuzzlite/build.sh $SRC/
