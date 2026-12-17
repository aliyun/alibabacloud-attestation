// Copyright (c) 2026 Alibaba Group and its affiliates

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestValueOrEnv(t *testing.T) {
	t.Setenv("KMSTOOL_TEST_VALUE", "from-env")

	if got := valueOrEnv("from-flag", "KMSTOOL_TEST_VALUE"); got != "from-flag" {
		t.Errorf("explicit flag must take precedence: got %q", got)
	}
	if got := valueOrEnv("", "KMSTOOL_TEST_VALUE"); got != "from-env" {
		t.Errorf("empty flag must fall back to env: got %q", got)
	}
	if got := valueOrEnv("", "KMSTOOL_TEST_UNSET"); got != "" {
		t.Errorf("empty flag and unset env must stay empty: got %q", got)
	}
}

func TestResolveCommonEnv(t *testing.T) {
	t.Setenv(envAccessKeyID, "env-id")
	t.Setenv(envAccessKeySecret, "env-secret")
	t.Setenv(envSecurityToken, "env-token")

	// Omitted flags fall back to environment variables.
	accessKeyID, accessKeySecret, securityToken = "", "", ""
	resolveCommonEnv()
	if accessKeyID != "env-id" || accessKeySecret != "env-secret" || securityToken != "env-token" {
		t.Errorf("env fallback failed: id=%q secret=%q token=%q", accessKeyID, accessKeySecret, securityToken)
	}

	// Explicit flag values are never overridden by the environment.
	accessKeyID, accessKeySecret, securityToken = "flag-id", "flag-secret", "flag-token"
	resolveCommonEnv()
	if accessKeyID != "flag-id" || accessKeySecret != "flag-secret" || securityToken != "flag-token" {
		t.Errorf("flags must take precedence: id=%q secret=%q token=%q", accessKeyID, accessKeySecret, securityToken)
	}
}

func TestValidateConfigWithEnv(t *testing.T) {
	t.Setenv(envAccessKeyID, "env-id")
	t.Setenv(envAccessKeySecret, "env-secret")

	endpoint = "kms.example.com"
	accessKeyID, accessKeySecret = "", ""

	// Both credentials missing from flags and env: must fail.
	t.Setenv(envAccessKeyID, "")
	t.Setenv(envAccessKeySecret, "")
	resolveCommonEnv()
	if err := validateConfig(); err == nil {
		t.Error("validateConfig must fail when credentials are absent from flags and env")
	}

	// Credentials supplied via env only: must pass.
	t.Setenv(envAccessKeyID, "env-id")
	t.Setenv(envAccessKeySecret, "env-secret")
	resolveCommonEnv()
	if err := validateConfig(); err != nil {
		t.Errorf("validateConfig must accept env credentials: %v", err)
	}
}

func TestResolveCommonEnvMixedWarning(t *testing.T) {
	t.Setenv(envAccessKeyID, "env-id")
	t.Setenv(envAccessKeySecret, "env-secret")
	t.Setenv(envSecurityToken, "env-token")

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	accessKeyID, accessKeySecret, securityToken = "flag-id", "flag-secret", ""
	resolveCommonEnv()
	os.Stderr = old
	w.Close()
	out, _ := io.ReadAll(r)

	if !strings.Contains(string(out), "mixed") {
		t.Errorf("expected mixed credentials warning, got %q", string(out))
	}
	if securityToken != "env-token" {
		t.Errorf("omitted token must still fall back to env: got %q", securityToken)
	}
}
