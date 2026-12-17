# Copyright (c) 2026 Alibaba Group and its affiliates

# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at

#     http://www.apache.org/licenses/LICENSE-2.0

# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

TOOLS         := kmstool-instance-cli uki-pcr-measurer
RELEASE_TOOLS := kmstool-instance-cli uki-pcr-measurer

BIN_DIR := bin
DIST_DIR := dist

GO      ?= go
# Release artifacts target Alinux ECS instances (x86_64 by default); override
# GOARCH=arm64 for ARM instances.
GOOS    ?= linux
GOARCH  ?= amd64

# Release builds strip symbols and paths; local builds keep them for debugging.
BUILD_FLAGS ?= -trimpath
RELEASE_LDFLAGS ?= -s -w

# nfpm builds the RPM packages. Running it through go run avoids a separate
# install step; override NFPM=nfpm to use a locally installed binary.
NFPM_VERSION ?= v2.38.0
NFPM ?= $(GO) run github.com/goreleaser/nfpm/v2/cmd/nfpm@$(NFPM_VERSION)

.PHONY: format test build release-build clean vet check-sh gofmt

# Public entry points; the targets below can also be run on their own.
format: gofmt

# -count=1: tests build the binary in a subprocess, so Go's cache misses source changes.
test: vet check-sh
	@for t in $(TOOLS); do \
		echo "==> go test ecs-attestation/$$t"; \
		(cd $$t && $(GO) test -count=1 ./...) || exit 1; \
	done

build:
	@echo "==> mkdir -p ecs-attestation/$(BIN_DIR)"
	@mkdir -p $(BIN_DIR)
	@for t in $(TOOLS); do \
		v="$$(sed -nE 's/^version:[[:space:]]*//p' $$t/nfpm.yaml)"; \
		if [ -z "$$v" ]; then \
			echo "Error: version not found in ecs-attestation/$$t/nfpm.yaml"; exit 1; \
		fi; \
		echo "==> go build ecs-attestation/$$t -> ecs-attestation/$(BIN_DIR)/$$t"; \
		(cd $$t && $(GO) build \
			-ldflags "-X main.version=$$v -X main.buildType=dev" \
			-o ../$(BIN_DIR)/$$t .) || exit 1; \
	done

# Cross-compile released tools and package each one as an RPM into a shared
# dist/ directory next to bin/. Each tool's package version lives in its own
# nfpm.yaml and is reused here to stamp the binary via -ldflags. Release builds
# require a clean working tree so the package matches the recorded commit.
release-build:
	@if [ -n "$$(git status --porcelain -- . ../sdk)" ]; then \
		echo "Error: uncommitted changes found; commit or clean them before release-build"; \
		git status --short -- .; \
		exit 1; \
	fi
	@echo "==> mkdir -p ecs-attestation/$(DIST_DIR)"
	@mkdir -p $(DIST_DIR)
	@for t in $(RELEASE_TOOLS); do \
		v="$$(sed -nE 's/^version:[[:space:]]*//p' $$t/nfpm.yaml)"; \
		if [ -z "$$v" ]; then \
			echo "Error: version not found in ecs-attestation/$$t/nfpm.yaml"; exit 1; \
		fi; \
		echo "==> go build (release) ecs-attestation/$$t -> ecs-attestation/$(DIST_DIR)/$$t"; \
		(cd $$t && CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
			$(GO) build $(BUILD_FLAGS) \
			-ldflags "$(RELEASE_LDFLAGS) -X main.version=$$v -X main.buildType=release" \
			-o ../$(DIST_DIR)/$$t .) || exit 1; \
		pkg="$${t}_$${v}_$(GOOS)_$(GOARCH).rpm"; \
		echo "==> nfpm package ecs-attestation/$$t -> ecs-attestation/$(DIST_DIR)/$$pkg"; \
		(cd $$t && GOARCH=$(GOARCH) \
			$(NFPM) package -p rpm -t "../$(DIST_DIR)/$$pkg") || exit 1; \
	done

clean:
	@echo "==> rm -rf ecs-attestation/$(BIN_DIR) ecs-attestation/$(DIST_DIR)"
	@rm -rf $(BIN_DIR) $(DIST_DIR)

vet:
	@for t in $(TOOLS); do \
		echo "==> go vet ecs-attestation/$$t"; \
		(cd $$t && $(GO) vet ./...) || exit 1; \
	done

# Syntax-check every shell script, including untracked ones.
check-sh:
	@for f in $$(git ls-files -co --exclude-standard '*.sh'); do \
		[ -f "$$f" ] || continue; \
		echo "==> bash -n $$f"; \
		bash -n "$$f" || exit 1; \
	done

# Rewrite the Go files of this directory with gofmt, including untracked ones,
# and list the files whose formatting changed.
gofmt:
	@changed="$$(git ls-files -co --exclude-standard '*.go' | while IFS= read -r f; do \
		[ -f "$$f" ] || continue; \
		gofmt -l -w "$$f" || exit 1; \
	done)" || exit 1; \
	if [ -n "$$changed" ]; then \
		printf 'The following files were formatted:\n%s\n' "$$changed"; \
	fi
