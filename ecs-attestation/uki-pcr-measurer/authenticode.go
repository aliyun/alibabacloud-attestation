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
	"encoding/binary"
	"fmt"
	"hash"
	"sort"
)

// peLayout captures the raw file offsets needed to compute an Authenticode
// digest and to locate the attribute certificate table of a PE/COFF image.
type peLayout struct {
	checksumOff   int // offset of the OptionalHeader.CheckSum field (4 bytes)
	certEntryOff  int // offset of the Certificate Table data directory entry (8 bytes)
	sizeOfHeaders int
	certTableOff  uint32
	certTableSize uint32
	sections      []peSection
}

type peSection struct {
	pointer int // PointerToRawData
	size    int // SizeOfRawData
}

// parsePE parses just enough of a PE/COFF image to locate the fields that the
// Authenticode digest algorithm needs.
func parsePE(image []byte) (*peLayout, error) {
	if len(image) < 0x40 {
		return nil, fmt.Errorf("image too small")
	}
	peOff := int(binary.LittleEndian.Uint32(image[0x3C:0x40]))
	if peOff < 0 || peOff+24 > len(image) || string(image[peOff:peOff+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("invalid PE signature")
	}

	coff := peOff + 4
	numSections := int(binary.LittleEndian.Uint16(image[coff+2 : coff+4]))
	sizeOfOptHeader := int(binary.LittleEndian.Uint16(image[coff+16 : coff+18]))
	optOff := coff + 20
	if optOff+2 > len(image) {
		return nil, fmt.Errorf("truncated optional header")
	}

	// The CheckSum field is at OptionalHeader+64 for both PE32 and PE32+.
	// The data directory starts at OptionalHeader+96 (PE32) or +112 (PE32+).
	magic := binary.LittleEndian.Uint16(image[optOff : optOff+2])
	var dataDirOff, numRvaOff int
	switch magic {
	case 0x10b: // PE32
		dataDirOff = optOff + 96
		numRvaOff = optOff + 92
	case 0x20b: // PE32+
		dataDirOff = optOff + 112
		numRvaOff = optOff + 108
	default:
		return nil, fmt.Errorf("unknown optional header magic 0x%x", magic)
	}

	// The Certificate Table lives at data directory index 4, so the image must
	// declare at least 5 data directory entries.
	if numRvaOff+4 > len(image) {
		return nil, fmt.Errorf("truncated optional header")
	}
	if binary.LittleEndian.Uint32(image[numRvaOff:numRvaOff+4]) < 5 {
		return nil, fmt.Errorf("PE has no certificate table directory entry")
	}

	// IMAGE_DIRECTORY_ENTRY_SECURITY is index 4; each entry is 8 bytes.
	certEntryOff := dataDirOff + 4*8
	if certEntryOff+8 > len(image) {
		return nil, fmt.Errorf("truncated data directory")
	}

	layout := &peLayout{
		checksumOff:   optOff + 64,
		certEntryOff:  certEntryOff,
		sizeOfHeaders: int(binary.LittleEndian.Uint32(image[optOff+60 : optOff+64])),
		certTableOff:  binary.LittleEndian.Uint32(image[certEntryOff : certEntryOff+4]),
		certTableSize: binary.LittleEndian.Uint32(image[certEntryOff+4 : certEntryOff+8]),
	}

	shBase := optOff + sizeOfOptHeader
	for i := 0; i < numSections; i++ {
		sh := shBase + i*40
		if sh+24 > len(image) {
			return nil, fmt.Errorf("truncated section header")
		}
		layout.sections = append(layout.sections, peSection{
			size:    int(binary.LittleEndian.Uint32(image[sh+16 : sh+20])),
			pointer: int(binary.LittleEndian.Uint32(image[sh+20 : sh+24])),
		})
	}

	return layout, nil
}

// authenticodeDigest computes the Authenticode digest of a PE/COFF image
// according to the "Windows Authenticode Portable Executable Signature Format"
// specification: the CheckSum field, the Certificate Table directory entry and
// the attribute certificate table itself are excluded from the hash.
func authenticodeDigest(image []byte, h hash.Hash) ([]byte, error) {
	l, err := parsePE(image)
	if err != nil {
		return nil, err
	}
	if l.checksumOff+4 > l.certEntryOff ||
		l.certEntryOff+8 > l.sizeOfHeaders ||
		l.sizeOfHeaders > len(image) {
		return nil, fmt.Errorf("invalid PE authenticode layout")
	}

	if l.certTableOff != 0 || l.certTableSize != 0 {
		if l.certTableOff == 0 || l.certTableSize == 0 ||
			uint64(l.certTableOff)+uint64(l.certTableSize) != uint64(len(image)) {
			return nil, fmt.Errorf("invalid PE certificate table: expected a non-empty table ending at EOF")
		}
		if int(l.certTableOff) < l.sizeOfHeaders {
			return nil, fmt.Errorf("invalid PE certificate table: overlaps PE headers")
		}
	}

	// 1. header up to CheckSum, 2. skip CheckSum (4 bytes),
	// 3. up to Certificate Table entry, 4. skip that entry (8 bytes),
	// 5. remainder of the headers.
	h.Write(image[:l.checksumOff])
	h.Write(image[l.checksumOff+4 : l.certEntryOff])
	h.Write(image[l.certEntryOff+8 : l.sizeOfHeaders])

	// Hash the section bodies in ascending PointerToRawData order.
	secs := append([]peSection(nil), l.sections...)
	sort.Slice(secs, func(i, j int) bool { return secs[i].pointer < secs[j].pointer })

	sum := l.sizeOfHeaders
	certTableOff := int(l.certTableOff)
	for _, s := range secs {
		if s.size == 0 {
			continue
		}
		if s.pointer < 0 || s.pointer+s.size > len(image) {
			return nil, fmt.Errorf("section exceeds image bounds")
		}
		if certTableOff != 0 && (s.size < 0 || s.pointer > certTableOff-s.size || s.size > certTableOff-sum) {
			return nil, fmt.Errorf("invalid PE certificate table: overlaps section data or precedes the trailing data range")
		}
		h.Write(image[s.pointer : s.pointer+s.size])
		sum += s.size
	}

	// Hash any trailing data, excluding the attribute certificate table.
	if len(image) > sum {
		extra := len(image) - sum - int(l.certTableSize)
		if extra > 0 {
			h.Write(image[sum : sum+extra])
		}
	}

	return h.Sum(nil), nil
}
