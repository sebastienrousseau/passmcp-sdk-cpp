# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

CMAKE ?= cmake
CTEST ?= ctest
BUILD_DIR ?= build

# The gate builds the fuzz targets with a replay main and runs their seed
# corpus under ctest. `make fuzz` runs them under libFuzzer, which needs
# clang with the compiler-rt fuzzer runtime (not Apple clang; on macOS,
# FUZZ_CXX=$$(brew --prefix llvm)/bin/clang++).
FUZZ_CXX ?= clang++
FUZZ_DIR ?= build-fuzz
FUZZ_SECONDS ?= 30
FUZZ_FLAGS ?= -fsanitize=address,undefined -fno-sanitize-recover=undefined
FUZZ_TARGETS = json http

# The SDK links OpenSSL's libcrypto (3.0 or later). CMake finds a system
# OpenSSL on Linux; macOS ships none, so use Homebrew's openssl@3 there.
ifeq ($(shell uname -s),Darwin)
OPENSSL_ROOT_DIR ?= $(shell brew --prefix openssl@3 2>/dev/null)
endif
OPENSSL_FLAGS := $(if $(OPENSSL_ROOT_DIR),-DOPENSSL_ROOT_DIR=$(OPENSSL_ROOT_DIR))

LOCAL_ECOSYSTEM :=$(abspath ../../Go/passmcp/ecosystem.json)
ifneq ($(wildcard $(LOCAL_ECOSYSTEM)),)
PASSMCP_ECOSYSTEM_URL ?= file://$(LOCAL_ECOSYSTEM)
endif

.PHONY: all check configure build lint test reuse family lockstep example fuzz clean

all: check

check: lint test reuse family lockstep example

configure:
	$(CMAKE) -B $(BUILD_DIR) -DPASSMCP_SDK_BUILD_FUZZERS=ON -DPASSMCP_SDK_FUZZ_ENGINE=standalone $(OPENSSL_FLAGS)

build: configure
	$(CMAKE) --build $(BUILD_DIR)

lint: build

test: build
	$(CTEST) --test-dir $(BUILD_DIR) --output-on-failure

reuse:
	reuse lint

family:
	PASSMCP_ECOSYSTEM_URL="$(PASSMCP_ECOSYSTEM_URL)" ./scripts/family.sh

lockstep:
	./scripts/lockstep.sh

example: build
	./$(BUILD_DIR)/quickstart

# libFuzzer with ASan and UBSan, FUZZ_SECONDS per target. New inputs go
# to $(FUZZ_DIR)/corpus, crash reproducers to $(FUZZ_DIR)/artifacts.
fuzz:
	$(CMAKE) -S . -B $(FUZZ_DIR) -DCMAKE_CXX_COMPILER=$(FUZZ_CXX) -DCMAKE_BUILD_TYPE=RelWithDebInfo \
	  -DPASSMCP_SDK_BUILD_FUZZERS=ON -DPASSMCP_SDK_FUZZ_ENGINE=libfuzzer $(OPENSSL_FLAGS) \
	  "-DCMAKE_CXX_FLAGS=$(FUZZ_FLAGS)" "-DCMAKE_EXE_LINKER_FLAGS=$(FUZZ_FLAGS)"
	$(CMAKE) --build $(FUZZ_DIR) --parallel
	@mkdir -p $(FUZZ_DIR)/artifacts
	@for target in $(FUZZ_TARGETS); do \
	  mkdir -p $(FUZZ_DIR)/corpus/$$target; \
	  echo "== passmcp_fuzz_$$target for $(FUZZ_SECONDS)s"; \
	  $(FUZZ_DIR)/fuzz/passmcp_fuzz_$$target -max_total_time=$(FUZZ_SECONDS) \
	    -artifact_prefix=$(FUZZ_DIR)/artifacts/$$target- -print_final_stats=1 \
	    $(FUZZ_DIR)/corpus/$$target fuzz/corpus/$$target || exit 1; \
	done

clean:
	rm -rf $(BUILD_DIR) $(FUZZ_DIR)
