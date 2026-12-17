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

// Test fixture builders: synthetic PE/COFF images (including UKIs) and
// Authenticode signatures. Everything is generated on the fly so the test
// suite needs no binary blobs checked into the repository.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Layout constants of the images produced by buildPE. The PE header is placed
// at a fixed offset so every field offset below is a compile-time constant,
// which lets the digest oracle work from known offsets instead of re-parsing
// the image with the code under test.
const (
	dosStubSize    = 0x80
	coffHeaderSize = 20
	optHeaderSize  = 240 // PE32+ optional header including 16 data directories
	sectionHdrSize = 40

	fileAlignment    = 0x200
	sectionAlignment = 0x1000

	machineAMD64  = 0x8664
	magicPE32Plus = 0x20b
)

const (
	peSigOff      = dosStubSize // "PE\0\0"
	coffOff       = peSigOff + 4
	optOff        = coffOff + coffHeaderSize
	checksumOff   = optOff + 64  // OptionalHeader.CheckSum
	dataDirOff    = optOff + 112 // PE32+ data directory
	certEntryOff  = dataDirOff + 4*8
	sectionHdrOff = optOff + optHeaderSize
)

type sectionSpec struct {
	name string
	data []byte
}

type sectionRef struct {
	pointer int
	size    int
}

// peImage is a generated PE image plus the layout metadata the digest oracle
// needs.
type peImage struct {
	raw           []byte
	sizeOfHeaders int
	sections      []sectionRef // in ascending PointerToRawData order
}

// buildPE assembles a minimal but spec-conformant PE32+ EFI image. When
// pkcs7 is non-empty the blob is appended as an attribute certificate table
// and referenced from the Certificate Table data directory entry.
func buildPE(t *testing.T, sections []sectionSpec, pkcs7 []byte) peImage {
	t.Helper()

	n := len(sections)
	sizeOfHeaders := align(sectionHdrOff+n*sectionHdrSize, fileAlignment)
	img := make([]byte, sizeOfHeaders)

	img[0], img[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(img[0x3C:], uint32(peSigOff))
	copy(img[peSigOff:], "PE\x00\x00")

	binary.LittleEndian.PutUint16(img[coffOff:], machineAMD64)
	binary.LittleEndian.PutUint16(img[coffOff+2:], uint16(n))
	binary.LittleEndian.PutUint16(img[coffOff+16:], optHeaderSize)
	binary.LittleEndian.PutUint16(img[coffOff+18:], 0x0022) // EXECUTABLE_IMAGE|LARGE_ADDRESS_AWARE

	binary.LittleEndian.PutUint16(img[optOff:], magicPE32Plus)
	binary.LittleEndian.PutUint32(img[optOff+32:], sectionAlignment)
	binary.LittleEndian.PutUint32(img[optOff+36:], fileAlignment)
	binary.LittleEndian.PutUint32(img[optOff+60:], uint32(sizeOfHeaders))
	// A non-zero CheckSum proves the field is excluded from the digest.
	binary.LittleEndian.PutUint32(img[optOff+64:], 0xdeadbeef)
	binary.LittleEndian.PutUint16(img[optOff+68:], 10) // EFI application
	binary.LittleEndian.PutUint32(img[optOff+108:], 16)

	// Section bodies are laid out contiguously from sizeOfHeaders, each padded
	// to FileAlignment, so the image never contains gaps.
	pointer := sizeOfHeaders
	virtual := sectionAlignment
	var bodies []byte
	var refs []sectionRef
	for i, s := range sections {
		if len(s.name) > 8 {
			t.Fatalf("section name %q exceeds 8 bytes", s.name)
		}
		raw := align(len(s.data), fileAlignment)
		if raw == 0 {
			t.Fatalf("section %q has no data", s.name)
		}

		sh := sectionHdrOff + i*sectionHdrSize
		copy(img[sh:sh+8], s.name)
		binary.LittleEndian.PutUint32(img[sh+8:], uint32(raw)) // VirtualSize
		binary.LittleEndian.PutUint32(img[sh+12:], uint32(virtual))
		binary.LittleEndian.PutUint32(img[sh+16:], uint32(raw)) // SizeOfRawData
		binary.LittleEndian.PutUint32(img[sh+20:], uint32(pointer))
		binary.LittleEndian.PutUint32(img[sh+36:], 0x40000040) // initialized data, read

		body := make([]byte, raw)
		copy(body, s.data)
		bodies = append(bodies, body...)
		refs = append(refs, sectionRef{pointer: pointer, size: raw})

		pointer += raw
		virtual += align(raw, sectionAlignment)
	}
	binary.LittleEndian.PutUint32(img[optOff+56:], uint32(virtual)) // SizeOfImage
	img = append(img, bodies...)

	// The certificate table goes last, and its declared size covers the 8-byte
	// alignment padding, exactly as produced by real signing tools.
	if len(pkcs7) > 0 {
		table := winCertificate(pkcs7)
		binary.LittleEndian.PutUint32(img[certEntryOff:], uint32(len(img)))
		binary.LittleEndian.PutUint32(img[certEntryOff+4:], uint32(len(table)))
		img = append(img, table...)
	}

	return peImage{raw: img, sizeOfHeaders: sizeOfHeaders, sections: refs}
}

// write stores the image in a temp file and returns its path.
func (p peImage) write(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, p.raw, 0o600); err != nil {
		t.Fatalf("could not write image %s: %v", name, err)
	}
	return path
}

// plainImage builds a non-UKI EFI application.
func plainImage(t *testing.T, marker string) peImage {
	t.Helper()
	return buildPE(t, []sectionSpec{{".text", []byte("code:" + marker)}}, nil)
}

// ukiOptions describes the UKI sections to generate.
type ukiOptions struct {
	// stubVersion, when non-empty, is embedded in the LoaderInfo magic string.
	stubVersion string
	// loaderInfoSection is the section carrying the LoaderInfo magic string.
	// Defaults to ".sdmagic".
	loaderInfoSection string
	// osrel is the content of the .osrel section; omitted when empty.
	osrel string
	// kernel is the inner PE image placed in the .linux section.
	kernel *peImage
	// pkcs7 is an optional Authenticode signature.
	pkcs7 []byte
}

// buildUKI assembles a Unified Kernel Image. Section order mirrors what
// systemd's ukify produces: metadata first, kernel payload last.
func buildUKI(t *testing.T, opts ukiOptions) peImage {
	t.Helper()

	sections := []sectionSpec{{".text", []byte("stub code")}}
	if opts.stubVersion != "" {
		name := opts.loaderInfoSection
		if name == "" {
			name = ".sdmagic"
		}
		magic := "#### LoaderInfo: systemd-stub " + opts.stubVersion + " ####\x00"
		sections = append(sections, sectionSpec{name, []byte(magic)})
	}
	if opts.osrel != "" {
		sections = append(sections, sectionSpec{".osrel", []byte(opts.osrel)})
	}
	if opts.kernel != nil {
		sections = append(sections, sectionSpec{".linux", opts.kernel.raw})
	}
	return buildPE(t, sections, opts.pkcs7)
}

const (
	osrelAlibabaCloudLinux3 = "ID=\"alinux\"\nNAME=\"Alibaba Cloud Linux\"\nVERSION_ID=\"3\"\n"
	osrelGeneric            = "ID=\"generic\"\nNAME=\"Generic Linux\"\nVERSION_ID=\"1\"\n"
)

// winCertificate wraps a PKCS#7 blob in a WIN_CERTIFICATE structure padded to
// an 8-byte boundary.
func winCertificate(pkcs7 []byte) []byte {
	dwLength := 8 + len(pkcs7)
	out := make([]byte, align(dwLength, 8))
	binary.LittleEndian.PutUint32(out[0:], uint32(dwLength))
	binary.LittleEndian.PutUint16(out[4:], 0x0200) // WIN_CERT_REVISION_2_0
	binary.LittleEndian.PutUint16(out[6:], 0x0002) // WIN_CERT_TYPE_PKCS_SIGNED_DATA
	copy(out[8:], pkcs7)
	return out
}

// newSelfSignedCert returns the DER bytes of a throwaway self-signed
// certificate.
func newSelfSignedCert(t *testing.T, commonName string) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("could not create certificate: %v", err)
	}
	return der
}

// pkcs7SignedData builds the minimal PKCS#7 ContentInfo/SignedData structure
// that an Authenticode signature parser needs to reach the certificate set.
func pkcs7SignedData(certs ...[]byte) []byte {
	// 1.2.840.113549.1.7.2 (signedData)
	oid := derTLV(0x06, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02})

	var certBlock []byte
	for _, c := range certs {
		certBlock = append(certBlock, c...)
	}
	signedData := derTLV(0x30, concat(
		derTLV(0x02, []byte{1}), // version
		derTLV(0x31, nil),       // digestAlgorithms SET
		derTLV(0x30, nil),       // contentInfo SEQUENCE
		derTLV(0xA0, certBlock), // certificates [0] IMPLICIT
	))
	return derTLV(0x30, concat(oid, derTLV(0xA0, signedData)))
}

// derTLV encodes a single ASN.1 DER tag-length-value element.
func derTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	switch n := len(content); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

// writeFile stores arbitrary fixture bytes in a temp file.
func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("could not write %s: %v", name, err)
	}
	return path
}

func align(v, a int) int {
	return (v + a - 1) / a * a
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
