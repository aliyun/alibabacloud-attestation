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

// Black-box functional tests for the uki-pcr-measurer CLI. Images and
// Authenticode signatures are generated in-memory, the tool is executed, and
// the emitted measurements are checked against the oracle in oracle_test.go.

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// TestOutputFormat pins the CLI output contract: exactly one measurement
// block, SHA256 only (SHA1 was removed), and 64-hex-char PCR values.
func TestOutputFormat(t *testing.T) {
	kernel := plainImage(t, "kernel")
	uki := buildUKI(t, ukiOptions{stubVersion: "258.0", kernel: &kernel})
	got := runMeasurer(t, "--image", uki.write(t, "uki.efi"))
	if len(got) != 1 {
		t.Fatalf("expected exactly one measurement block, got %d", len(got))
	}
	m := got[0]
	if m.HashAlgorithm != "SHA256" {
		t.Errorf("HashAlgorithm = %q, want SHA256", m.HashAlgorithm)
	}
	for name, v := range map[string]string{"PCR4": m.PCR4, "PCR12": m.PCR12} {
		if len(v) != 64 {
			t.Errorf("%s has length %d, want 64", name, len(v))
			continue
		}
		if _, err := hex.DecodeString(v); err != nil {
			t.Errorf("%s is not hex: %v", name, err)
		}
	}
	if m.PCR12 != zeroPCR() {
		t.Errorf("PCR12 = %s, want all zeros", m.PCR12)
	}
}

// TestMissingImageFlag: --image is required.
func TestMissingImageFlag(t *testing.T) {
	stderr := runMeasurerExpectFailure(t)
	if !strings.Contains(stderr, "--image is required") {
		t.Errorf("unexpected error message: %q", stderr)
	}
}

// TestSeparatorDigest verifies the EV_SEPARATOR convention against a widely
// known SHA256 digest of 0x00000000.
func TestSeparatorDigest(t *testing.T) {
	got := separatorDigestSHA256
	want := hexOf(sha256Of([]byte{0, 0, 0, 0}))
	if got != want {
		t.Errorf("pinned separator digest %s does not match %s", got, want)
	}
}

// TestPlainImageRejected: a non-UKI EFI image (no .linux section) is not
// supported and must fail.
func TestPlainImageRejected(t *testing.T) {
	img := plainImage(t, "bootloader")
	stderr := runMeasurerExpectFailure(t, "--image", img.write(t, "bootloader.efi"))
	if !strings.Contains(stderr, "is not a UKI") {
		t.Errorf("unexpected error message: %q", stderr)
	}
}

// TestMultipleImagesRejected: only one --image may be given.
func TestMultipleImagesRejected(t *testing.T) {
	ka := plainImage(t, "kernel-a")
	kb := plainImage(t, "kernel-b")
	a := buildUKI(t, ukiOptions{stubVersion: "258.0", kernel: &ka})
	b := buildUKI(t, ukiOptions{stubVersion: "258.0", kernel: &kb})

	stderr := runMeasurerExpectFailure(t, "--image", a.write(t, "a.efi"), "--image", b.write(t, "b.efi"))
	if !strings.Contains(stderr, "only one --image") {
		t.Errorf("unexpected error message: %q", stderr)
	}
}

// TestUKIStub258LoadsKernelDirectly: systemd-stub >= 258 loads the kernel by
// itself, so the inner image is never measured into PCR4.
func TestUKIStub258LoadsKernelDirectly(t *testing.T) {
	kernel := plainImage(t, "kernel")
	uki := buildUKI(t, ukiOptions{stubVersion: "258.0", kernel: &kernel})

	got := runMeasurer(t, "--image", uki.write(t, "uki.efi"))
	want := expectedPCR4(uki.authenticodeDigest())
	if got[0].PCR4 != want {
		t.Errorf("PCR4 = %s, want %s", got[0].PCR4, want)
	}
}

// TestUKIStub252Rejected: versions other than 258 are rejected, and the error
// states the requirement.
func TestUKIStub252Rejected(t *testing.T) {
	kernel := plainImage(t, "kernel")
	uki := buildUKI(t, ukiOptions{stubVersion: "252.0", kernel: &kernel})

	stderr := runMeasurerExpectFailure(t, "--image", uki.write(t, "uki.efi"))
	if !strings.Contains(stderr, "requires version 258") {
		t.Errorf("unexpected error message: %q", stderr)
	}
}

// TestUKILoaderInfoInOtherSection: stubs keep the LoaderInfo magic in a
// section other than .sdmagic; the version is still detected and accepted
// when it is 258.
func TestUKILoaderInfoInOtherSection(t *testing.T) {
	kernel := plainImage(t, "kernel")
	uki := buildUKI(t, ukiOptions{
		stubVersion:       "258.0",
		loaderInfoSection: ".data",
		kernel:            &kernel,
	})

	got := runMeasurer(t, "--image", uki.write(t, "uki.efi"))
	want := expectedPCR4(uki.authenticodeDigest())
	if got[0].PCR4 != want {
		t.Errorf("PCR4 = %s, want %s", got[0].PCR4, want)
	}
}

// TestUKIAliLinux3Rejected: Alibaba Cloud Linux 3 UKIs carry systemd-stub
// 252 and are rejected by the version requirement.
func TestUKIAliLinux3Rejected(t *testing.T) {
	kernel := plainImage(t, "kernel")
	uki := buildUKI(t, ukiOptions{stubVersion: "252.0", osrel: osrelAlibabaCloudLinux3, kernel: &kernel})

	stderr := runMeasurerExpectFailure(t, "--image", uki.write(t, "uki.efi"))
	if !strings.Contains(stderr, "requires version 258") {
		t.Errorf("unexpected error message: %q", stderr)
	}
}

// TestSignedUKIMeasurement: a signed UKI is measured with the Authenticode
// digest of the image itself, excluding the appended signature.
func TestSignedUKIMeasurement(t *testing.T) {
	cert := newSelfSignedCert(t, "uki signer")

	signedKernel := plainImage(t, "signed kernel")
	signed := buildUKI(t, ukiOptions{stubVersion: "258.0", kernel: &signedKernel, pkcs7: pkcs7SignedData(cert)})

	got := runMeasurer(t, "--image", signed.write(t, "signed.efi"))
	want := expectedPCR4(signed.authenticodeDigest())
	if got[0].PCR4 != want {
		t.Errorf("PCR4 = %s, want %s", got[0].PCR4, want)
	}
}

func TestInvalidPECertificateTable(t *testing.T) {
	kernel := plainImage(t, "kernel")
	uki := buildUKI(t, ukiOptions{stubVersion: "258.0", kernel: &kernel})
	fileSize := uint32(len(uki.raw))
	headerSize := uint32(uki.sizeOfHeaders)
	const badRange = "expected a non-empty table ending at EOF"

	for _, tt := range []struct {
		name   string
		offset uint32
		size   uint32
		want   string
	}{
		{"missing offset", 0, 8, badRange},
		{"missing size", fileSize, 0, badRange},
		{"offset outside image", fileSize + 8, 8, badRange},
		{"table extends beyond image", fileSize - 8, 16, badRange},
		{"table ends before EOF", fileSize - 16, 8, badRange},
		{"overlaps headers", headerSize - 8, fileSize - headerSize + 8, "overlaps PE headers"},
		{"overlaps section data", fileSize - 8, 8, "overlaps section data"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			img := uki
			img.raw = append([]byte(nil), uki.raw...)
			binary.LittleEndian.PutUint32(img.raw[certEntryOff:], tt.offset)
			binary.LittleEndian.PutUint32(img.raw[certEntryOff+4:], tt.size)
			stderr := runMeasurerExpectFailure(t, "--image", img.write(t, "uki.efi"))
			if !strings.Contains(stderr, "invalid PE certificate table: "+tt.want) {
				t.Errorf("unexpected error message: %q", stderr)
			}
		})
	}
}

func TestMissingImageFile(t *testing.T) {
	stderr := runMeasurerExpectFailure(t, "--image", "/nonexistent/image.efi")
	if !strings.Contains(stderr, "could not read image") {
		t.Errorf("unexpected error message: %q", stderr)
	}
}

func TestNonPEImageFails(t *testing.T) {
	path := writeFile(t, "notape.bin", []byte("this is not a PE file at all"))
	stderr := runMeasurerExpectFailure(t, "--image", path)
	if !strings.Contains(stderr, "could not parse PE") {
		t.Errorf("unexpected error message: %q", stderr)
	}
}

// TestUKIWithUndeterminableStubVersion: a UKI with neither LoaderInfo nor a
// known .osrel cannot be measured and must fail.
func TestUKIWithUndeterminableStubVersion(t *testing.T) {
	kernel := plainImage(t, "kernel")
	uki := buildUKI(t, ukiOptions{osrel: osrelGeneric, kernel: &kernel})
	stderr := runMeasurerExpectFailure(t, "--image", uki.write(t, "uki.efi"))
	if !strings.Contains(stderr, "systemd-stub version") {
		t.Errorf("unexpected error message: %q", stderr)
	}
}
