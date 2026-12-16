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

package vtpm

import (
	"errors"
	"fmt"

	legacytpm2 "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// TPMGuest is a handle to the ECS instance vTPM. It is not safe for
// concurrent use; callers that need parallelism must serialize access
// or open one TPMGuest per goroutine.
type TPMGuest struct {
	theTPM transport.TPMCloser
}

// NewTPMGuest opens the ECS instance vTPM device and returns a handle for
// producing attestation quotes and reading NV data. The caller must
// call Close to release the underlying file descriptor.
//
// The error comes from opening the device, typically because it is absent or
// not accessible; on Linux it is never ErrUnsupportedPlatform.
func NewTPMGuest() (*TPMGuest, error) {
	rwc, err := legacytpm2.OpenTPM()
	if err != nil {
		return nil, fmt.Errorf("vtpm: open vTPM: %w", err)
	}
	return &TPMGuest{theTPM: transport.FromReadWriteCloser(rwc)}, nil
}

// Close releases the underlying TPM file descriptor. Safe to call once;
// subsequent calls return the underlying close error. It must not be called
// concurrently with any other TPMGuest method.
func (t *TPMGuest) Close() error {
	if t == nil || t.theTPM == nil {
		return nil
	}
	return t.theTPM.Close()
}

// CreateEK creates a primary key under the endorsement hierarchy from
// tpmTPublic and persists it at handle. It is idempotent: if the handle
// is already populated, the call returns nil without error.
//
// Use SigningEKRSATemplate with SigningEKRSAHandle to create the key that
// signs quotes. TPM errors are not wrapped, so callers can test them with
// errors.Is against go-tpm TPMRC values.
func (t *TPMGuest) CreateEK(tpmTPublic tpm2.TPMTPublic, handle tpm2.TPMHandle) (retErr error) {
	createEK, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(tpmTPublic),
	}.Execute(t.theTPM)
	if err != nil {
		return err
	}

	// Flush the transient EK on every return path, joining the flush error
	// to whatever the function is already returning.
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: createEK.ObjectHandle}
		if _, ferr := flush.Execute(t.theTPM); ferr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("vtpm: flush EK: %w", ferr))
		}
	}()

	_, err = tpm2.EvictControl{
		Auth: tpm2.TPMRHOwner,
		ObjectHandle: &tpm2.NamedHandle{
			Handle: createEK.ObjectHandle,
			Name:   createEK.Name,
		},
		PersistentHandle: handle,
	}.Execute(t.theTPM)
	if isNVDefinedError(err) {
		// Persistent handle is already populated; CreateEK is idempotent.
		return nil
	}
	return err
}

// GetQuote produces a TPM2_Quote over PCRs 0-23 (SHA-256 bank) with
// userData bound as the qualifying data, and returns the quote together
// with the PCR readings and the signing endorsement key certificate
// stored in the signing EK certificate NV index.
//
// handle must reference a persisted signing key, normally SigningEKRSAHandle.
// userData is bound as the quote's qualifying data and is limited to 64 bytes
// by the TPM. Errors come from the TPM unwrapped; the certificate contents are
// not validated.
func (t *TPMGuest) GetQuote(handle tpm2.TPMHandle, userData []byte) (*QuoteReport, error) {
	readPublic, err := tpm2.ReadPublic{ObjectHandle: handle}.Execute(t.theTPM)
	if err != nil {
		return nil, err
	}
	quote, err := tpm2.Quote{
		SignHandle: tpm2.NamedHandle{
			Handle: handle,
			Name:   readPublic.Name,
		},
		QualifyingData: tpm2.TPM2BData{Buffer: userData},
		InScheme:       tpm2.TPMTSigScheme{},
		PCRSelect: tpm2.TPMLPCRSelection{
			PCRSelections: []tpm2.TPMSPCRSelection{
				{
					Hash:      tpm2.TPMAlgSHA256,
					PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23),
				},
			},
		},
	}.Execute(t.theTPM)
	if err != nil {
		return nil, err
	}

	// PCR 0-7
	pcrSelection0, err := tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7),
			},
		},
	}}.Execute(t.theTPM)
	if err != nil {
		return nil, err
	}

	// PCR 8-15
	pcrSelection8, err := tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: tpm2.PCClientCompatible.PCRs(8, 9, 10, 11, 12, 13, 14, 15),
			},
		},
	}}.Execute(t.theTPM)
	if err != nil {
		return nil, err
	}

	// PCR 16-23
	pcrSelection16, err := tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: tpm2.PCClientCompatible.PCRs(16, 17, 18, 19, 20, 21, 22, 23),
			},
		},
	}}.Execute(t.theTPM)
	if err != nil {
		return nil, err
	}

	var tpmlDigest = tpm2.TPMLDigest{
		Digests: append(pcrSelection0.PCRValues.Digests, pcrSelection8.PCRValues.Digests...),
	}
	tpmlDigest.Digests = append(tpmlDigest.Digests, pcrSelection16.PCRValues.Digests...)

	var tpmlPCRSelection = tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: tpm2.PCClientCompatible.PCRs(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23),
			},
		},
	}

	cert, err := t.ReadNV(SigningEKCertNVHandle)
	if err != nil {
		return nil, err
	}

	return &QuoteReport{
		Quoted:    tpm2.Marshal(quote.Quoted),
		Signature: tpm2.Marshal(quote.Signature),
		PCRInfo: PCRInfo{
			PCRValues:        tpm2.Marshal(tpmlDigest),
			PCRSelectionOut:  tpm2.Marshal(tpmlPCRSelection),
			PCRUpdateCounter: pcrSelection16.PCRUpdateCounter,
		},
		Cert: cert,
	}, nil
}

// GetPrimaryKeyInfo reads the public area of the persistent key at
// handle and returns its serialized Name, qualified Name, and public
// area for verification by a relying party. It does no verification itself.
func (t *TPMGuest) GetPrimaryKeyInfo(handle tpm2.TPMHandle) (*PrimaryKeyInfo, error) {
	public, err := tpm2.ReadPublic{ObjectHandle: handle}.Execute(t.theTPM)
	if err != nil {
		return nil, err
	}
	return &PrimaryKeyInfo{
		Name:          tpm2.Marshal(public.Name),
		QualifiedName: tpm2.Marshal(public.QualifiedName),
		OutPublic:     tpm2.Marshal(public.OutPublic),
	}, nil
}

// ReadNV reads the full contents of the NV index at handle, chunking
// reads to respect the TPM's NV buffer maximum reported by TPM_PT_NV_BUFFER_MAX.
//
// The index is read with owner authorization and an empty password, so it only
// works for indexes that accept that policy.
func (t *TPMGuest) ReadNV(handle tpm2.TPMHandle) ([]byte, error) {
	ekCertPublic, err := tpm2.NVReadPublic{NVIndex: handle}.Execute(t.theTPM)
	if err != nil {
		return nil, err
	}
	ekCertPublicData, err := ekCertPublic.NVPublic.Contents()
	if err != nil {
		return nil, err
	}

	getCap, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTNVBufferMax),
		PropertyCount: 1,
	}.Execute(t.theTPM)
	if err != nil {
		return nil, err
	}
	property, err := getCap.CapabilityData.Data.TPMProperties()
	if err != nil {
		return nil, err
	}
	if len(property.TPMProperty) == 0 {
		return nil, errors.New("vtpm: vTPM returned no TPM properties")
	}
	nvMaxProp := property.TPMProperty[0]
	if nvMaxProp.Value == 0 || nvMaxProp.Value > 0xFFFF {
		return nil, fmt.Errorf("vtpm: invalid NV buffer max %d", nvMaxProp.Value)
	}

	nvDataSize := ekCertPublicData.DataSize
	nvMaxBufferSize := uint16(nvMaxProp.Value)
	round, err := chunkCount(uint32(nvDataSize), uint32(nvMaxBufferSize))
	if err != nil {
		return nil, err
	}
	nvData := []byte("")
	for i := 0; i < round; i++ {
		var size uint16
		if i != round-1 {
			size = nvMaxBufferSize
		} else {
			size = nvDataSize - nvMaxBufferSize*uint16(i)
		}
		nvCert, err := tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{
				Handle: tpm2.TPMRHOwner,
				Auth:   tpm2.PasswordAuth([]byte("")),
			},
			NVIndex: tpm2.NamedHandle{
				Handle: ekCertPublicData.NVIndex,
				Name:   ekCertPublic.NVName,
			},
			Size:   size,
			Offset: uint16(i) * nvMaxBufferSize,
		}.Execute(t.theTPM)
		if err != nil {
			return nil, err
		}
		nvData = append(nvData, nvCert.Data.Buffer...)
	}

	return nvData, nil
}
