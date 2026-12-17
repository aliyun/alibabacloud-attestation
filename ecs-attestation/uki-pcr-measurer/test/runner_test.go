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

package test

// CLI runner used by the black-box functional tests. The binary is built once
// per test binary invocation into a temp directory so tests never touch a
// stale artifact from the source tree.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

var (
	buildOnce sync.Once
	buildPath string
	buildErr  error
)

// binaryPath builds uki-pcr-measurer from the parent module and returns the
// path to the resulting executable.
func binaryPath(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "uki-pcr-measurer-bin-*")
		if err != nil {
			buildErr = err
			return
		}
		buildPath = filepath.Join(dir, "uki-pcr-measurer")
		cmd := exec.Command("go", "build", "-o", buildPath, "..")
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			buildErr = err
		}
	})
	if buildErr != nil {
		t.Fatalf("could not build uki-pcr-measurer: %v", buildErr)
	}
	return buildPath
}

// measurements is the parsed JSON output emitted by uki-pcr-measurer.
type measurements struct {
	HashAlgorithm string `json:"HashAlgorithm"`
	PCR4          string `json:"PCR4"`
	PCR12         string `json:"PCR12"`
}

// runMeasurer executes the CLI with the given flags and returns each
// per-algorithm block that appears in stdout, in order.
func runMeasurer(t *testing.T, args ...string) []measurements {
	t.Helper()

	cmd := exec.Command(binaryPath(t), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("uki-pcr-measurer failed: %v\nstderr:\n%s", err, stderr.String())
	}

	dec := json.NewDecoder(&stdout)
	var out []measurements
	for dec.More() {
		var wrapper struct {
			Measurements measurements `json:"Measurements"`
		}
		if err := dec.Decode(&wrapper); err != nil {
			t.Fatalf("could not decode CLI output: %v\noutput:\n%s", err, stdout.String())
		}
		out = append(out, wrapper.Measurements)
	}
	if len(out) == 0 {
		t.Fatalf("uki-pcr-measurer produced no output; stderr:\n%s", stderr.String())
	}
	return out
}

// runMeasurerExpectFailure runs the CLI and asserts a non-zero exit code.
func runMeasurerExpectFailure(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(binaryPath(t), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatalf("uki-pcr-measurer unexpectedly succeeded; stdout:\n%s", stdout.String())
	}
	return stderr.String()
}

// hexOf renders a byte slice as lowercase hex.
func hexOf(b []byte) string {
	return hex.EncodeToString(b)
}
