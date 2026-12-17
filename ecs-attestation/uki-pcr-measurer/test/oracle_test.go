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

// Independent re-implementation of the measurement math described by the TCG
// PC Client Platform Firmware Profile, used as the expected-value oracle. It
// deliberately derives digests from the fixture layout metadata rather than by
// re-parsing images, so a bug in the PE parser under test cannot cancel itself
// out in the expectation.

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// evEfiActionBootOption is the EV_EFI_ACTION string measured into PCR[4]
// before the first boot application.
const evEfiActionBootOption = "Calling EFI Application from Boot Option"

// separatorDigestSHA256 is the well-known SHA256 EV_SEPARATOR digest, i.e.
// H(0x00000000). Hard-coded to pin the separator convention.
const separatorDigestSHA256 = "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"

// pcrOracle mirrors a TPM PCR bank: new = H(old || measurement).
type pcrOracle struct {
	value []byte
}

func newPcrOracle() *pcrOracle {
	return &pcrOracle{value: make([]byte, sha256.Size)}
}

func (p *pcrOracle) extend(measurement []byte) *pcrOracle {
	h := sha256.New()
	h.Write(p.value)
	h.Write(measurement)
	p.value = h.Sum(nil)
	return p
}

func (p *pcrOracle) hex() string {
	return hex.EncodeToString(p.value)
}

// zeroPCR is the value of a PCR that was never extended.
func zeroPCR() string {
	return strings.Repeat("00", sha256.Size)
}

// authenticodeDigest computes the expected Authenticode digest of a generated
// image: the CheckSum field, the Certificate Table directory entry and the
// attribute certificate table are excluded, and section bodies are hashed in
// ascending PointerToRawData order.
func (p peImage) authenticodeDigest() []byte {
	h := sha256.New()
	h.Write(p.raw[:checksumOff])
	h.Write(p.raw[checksumOff+4 : certEntryOff])
	h.Write(p.raw[certEntryOff+8 : p.sizeOfHeaders])
	for _, s := range p.sections {
		h.Write(p.raw[s.pointer : s.pointer+s.size])
	}
	return h.Sum(nil)
}

// pcr4 builds the expected PCR[4] value from the measurements of the boot
// applications, in load order.
func expectedPCR4(imageDigests ...[]byte) string {
	p := newPcrOracle().
		extend(sha256Of([]byte(evEfiActionBootOption))).
		extend(sha256Of([]byte{0, 0, 0, 0}))
	for _, d := range imageDigests {
		p.extend(d)
	}
	return p.hex()
}

func sha256Of(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}
