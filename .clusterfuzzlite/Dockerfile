# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# ClusterFuzzLite build image: OSS-Fuzz's base-builder (clang with
# libFuzzer and the sanitizers), pinned by digest. build.sh compiles the
# SDK and the fuzz targets with the compiler directly. The one thing it
# adds is OpenSSL's source, which the SDK links for SHA-2
# (docs/adr/0003-openssl-libcrypto-for-sha2.md): the 3.5 LTS release
# tarball, pinned by SHA-256, which build.sh compiles under the same
# sanitizer as the fuzz targets.
FROM gcr.io/oss-fuzz-base/base-builder:v1@sha256:776070a6a2331b61aa17e6951ba7318be1a1a3df9f3c3228e83151b06a0cc7dd
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
RUN curl -fsSL -o /tmp/openssl.tar.gz \
      "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  /tmp/openssl.tar.gz" | sha256sum -c - \
 && mkdir "$SRC/openssl" \
 && tar -xzf /tmp/openssl.tar.gz -C "$SRC/openssl" --strip-components=1 \
 && rm /tmp/openssl.tar.gz
COPY . $SRC/passmcp-sdk-cpp
WORKDIR $SRC/passmcp-sdk-cpp
COPY .clusterfuzzlite/build.sh $SRC/
