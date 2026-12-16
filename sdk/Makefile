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

MODULES := attest/vtpm kms

GO      ?= go

.PHONY: test format vet check-cross gofmt

# Public entry points; the targets below can also be run on their own.
test: vet check-cross
	@for m in $(MODULES); do \
		echo "==> go test sdk/$$m"; \
		(cd $$m && $(GO) test ./...) || exit 1; \
	done

format: gofmt

vet:
	@for m in $(MODULES); do \
		echo "==> go vet sdk/$$m"; \
		(cd $$m && $(GO) vet ./...) || exit 1; \
	done

check-cross:
	@for m in $(MODULES); do \
		echo "==> go build (windows/amd64) sdk/$$m"; \
		(cd $$m && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build ./...) || exit 1; \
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
