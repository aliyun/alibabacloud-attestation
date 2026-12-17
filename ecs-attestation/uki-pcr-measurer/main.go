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
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"hash"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
)

type efiImage struct {
	raw []byte
	pe  *pe.File
}

type algorithm struct {
	name    string
	newHash func() hash.Hash
}

// version and buildType are overridden at build time with
// -ldflags "-X main.version=... -X main.buildType=..."; builds without
// injection report "dev". The VCS revision and dirty state come from Go's
// build info.
var (
	version   = "dev"
	buildType = "dev"
)

// formatVersion reports the version, build type, and the VCS revision the
// binary was built from, marking dirty working trees.
func formatVersion() string {
	v := version
	if buildType != "dev" {
		v += "-" + buildType
	}
	commit, dirty := vcsInfo()
	if commit == "" {
		return v
	}
	if dirty {
		return fmt.Sprintf("%s (commit %s, dirty)", v, commit)
	}
	return fmt.Sprintf("%s (commit %s)", v, commit)
}

// vcsInfo returns the short commit hash and dirty flag embedded by go build.
func vcsInfo() (commit string, dirty bool) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", false
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			if len(s.Value) > 7 {
				commit = s.Value[:7]
			} else {
				commit = s.Value
			}
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	return commit, dirty
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Printf("uki-pcr-measurer version %s\n", formatVersion())
		os.Exit(0)
	}

	var imagePath string
	var showVersion bool
	flag.BoolVar(&showVersion, "version", false, "print version information and exit")
	flag.Func("image", "path of the UKI file (required; exactly one)", func(v string) error {
		if imagePath != "" {
			return errors.New("only one --image may be given")
		}
		imagePath = v
		return nil
	})
	flag.Parse()

	if showVersion {
		fmt.Printf("uki-pcr-measurer version %s\n", formatVersion())
		os.Exit(0)
	}

	if flag.NArg() > 0 {
		fatal(fmt.Errorf("unexpected positional argument %q; run 'uki-pcr-measurer --help' for usage", flag.Arg(0)))
	}

	if imagePath == "" {
		fatal(errors.New("--image is required"))
	}
	raw, err := os.ReadFile(imagePath)
	if err != nil {
		fatal(fmt.Errorf("could not read image from %s: %w", imagePath, err))
	}
	pf, err := pe.NewFile(bytes.NewReader(raw))
	if err != nil {
		fatal(fmt.Errorf("could not parse PE file from %s: %w", imagePath, err))
	}
	// A .linux section marks the image as a Unified Kernel Image. Only UKIs are supported.
	if pf.Section(".linux") == nil {
		fatal(fmt.Errorf("%s is not a UKI: missing .linux section", imagePath))
	}
	img := &efiImage{raw: raw, pe: pf}

	// The digest is computed for each supported algorithm. Currently only
	// SHA256 is enabled; add more entries here to support additional banks.
	algorithms := []algorithm{
		{"SHA256", sha256.New},
	}
	for _, algo := range algorithms {
		p4, err := pcr4(algo.newHash, img)
		if err != nil {
			fatal(err)
		}
		p12 := newPcr(algo.newHash).value
		printBuildInfo(algo.name, map[int][]byte{4: p4, 12: p12})
	}
}

// pcr4 implements TCG PC Client Platform Firmware Profile 3.3.4.5:
// PCR[4] - Boot Manager Code and Boot Attempts.
func pcr4(newHash func() hash.Hash, img *efiImage) ([]byte, error) {
	p := newPcr(newHash)

	// EV_EFI_ACTION "Calling EFI Application from Boot Option".
	p.extend(hashOf(newHash, []byte("Calling EFI Application from Boot Option")))
	// EV_SEPARATOR, recorded prior to the first Ready to Boot call.
	p.extend(separatorHash(newHash))

	// EV_EFI_BOOT_SERVICES_APPLICATION for the UKI image.
	imageHash, err := authenticodeDigest(img.raw, newHash())
	if err != nil {
		return nil, err
	}
	p.extend(imageHash)

	stubVersion, ok := stubMajorVersion(img)
	if !ok {
		return nil, fmt.Errorf("could not determine systemd-stub version of UKI")
	}
	// fmt.Fprintf(os.Stderr, "[debug] systemd-stub version: %d\n", stubVersion)

	// Only systemd-stub version 258 is currently supported. Version 258 loads
	// and runs the kernel directly, so the inner kernel image is never
	// measured into PCR[4].
	if stubVersion != 258 {
		return nil, fmt.Errorf("unsupported systemd-stub version %d: this tool requires version 258", stubVersion)
	}

	return p.value, nil
}

// stubMajorVersion determines the systemd-stub major version of a UKI, trying
// the .sdmagic section first, then scanning other sections for the LoaderInfo
// magic string.
func stubMajorVersion(img *efiImage) (uint32, bool) {
	if s := img.pe.Section(".sdmagic"); s != nil {
		if d, err := s.Data(); err == nil {
			if v, ok := parseStubMajorVersion(d); ok {
				return v, true
			}
		}
	}

	// Older systemd-stub versions embed the LoaderInfo magic in another section
	// (e.g. .data). The large UKI payload sections are skipped.
	for _, s := range img.pe.Sections {
		if s.Name == ".linux" || s.Name == ".initrd" {
			continue
		}
		if d, err := s.Data(); err == nil {
			if v, ok := parseStubMajorVersion(d); ok {
				return v, true
			}
		}
	}

	return 0, false
}

// parseStubMajorVersion extracts the major version from the
// "#### LoaderInfo: systemd-stub <version> ####" magic string.
func parseStubMajorVersion(data []byte) (uint32, bool) {
	prefix := []byte("#### LoaderInfo: systemd-stub ")
	idx := bytes.Index(data, prefix)
	if idx < 0 {
		return 0, false
	}
	rest := data[idx+len(prefix):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	v, err := strconv.Atoi(string(rest[:end]))
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func printBuildInfo(algoName string, pcrs map[int][]byte) {
	keys := make([]int, 0, len(pcrs))
	for k := range pcrs {
		keys = append(keys, k)
	}
	sort.Ints(keys)

	var b strings.Builder
	b.WriteString("{\n  \"Measurements\": {\n")
	fmt.Fprintf(&b, "    \"HashAlgorithm\": %q,\n", algoName)
	for i, k := range keys {
		sep := ","
		if i == len(keys)-1 {
			sep = ""
		}
		fmt.Fprintf(&b, "    \"PCR%d\": %q%s\n", k, hex.EncodeToString(pcrs[k]), sep)
	}
	b.WriteString("  }\n}")
	fmt.Println(b.String())
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
