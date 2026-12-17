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
	"hash"
)

// Pcr models a TPM Platform Configuration Register.
//
// A PCR is never a plain hash of some data; it is a running register that is
// "extended" with successive measurements: new = H(old || measurement).
type Pcr struct {
	newHash func() hash.Hash
	value   []byte
}

// newPcr returns a PCR initialised to all zeros (length = hash output size).
func newPcr(newHash func() hash.Hash) *Pcr {
	return &Pcr{newHash: newHash, value: make([]byte, newHash().Size())}
}

// extend applies new = H(old || measurement).
func (p *Pcr) extend(measurement []byte) {
	h := p.newHash()
	h.Write(p.value)
	h.Write(measurement)
	p.value = h.Sum(nil)
}

// hashOf hashes the concatenation of the given byte slices.
func hashOf(newHash func() hash.Hash, parts ...[]byte) []byte {
	h := newHash()
	for _, part := range parts {
		h.Write(part)
	}
	return h.Sum(nil)
}

// separatorHash returns the EV_SEPARATOR measurement, i.e. H(0x00000000).
func separatorHash(newHash func() hash.Hash) []byte {
	return hashOf(newHash, []byte{0, 0, 0, 0})
}
