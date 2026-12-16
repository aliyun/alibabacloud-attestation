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

// Package vtpm provides access to the ECS instance vTPM for producing
// attestation quotes. Quote verification is intentionally out of scope
// and is expected to be performed by the relying party (e.g. KMS).
package vtpm

import (
	"crypto/rsa"
	"errors"

	"github.com/google/go-tpm/tpm2"
)

// Persistent handles used by the ECS instance vTPM.
const (
	RSAEKHandle  = tpm2.TPMHandle(0x81010001)
	ECCEKHandle  = tpm2.TPMHandle(0x81010002)
	RSAAIKHandle = tpm2.TPMHandle(0x81010003)
	ECCAIKHandle = tpm2.TPMHandle(0x81010004)
	// SigningEKRSAHandle is the handle of the RSA signing key that signs quotes.
	SigningEKRSAHandle = tpm2.TPMHandle(0x81010005)
	SigningEKECCHandle = tpm2.TPMHandle(0x81010006)

	// EKCertNVHandle is the NV index holding the endorsement key certificate.
	EKCertNVHandle = tpm2.TPMHandle(0x1C00002)
	// SigningEKCertNVHandle is the NV index holding the signing EK certificate.
	SigningEKCertNVHandle = tpm2.TPMHandle(0x1C00032)
)

// SigningEKRSATemplate is the TPM 2.0 public template for the signing
// endorsement key used by the ECS instance to produce quotes: a restricted
// RSA-2048 key with the RSASSA-SHA256 scheme, authorized by
// TPM2_PolicySecret(RH_ENDORSEMENT). Pass it with SigningEKRSAHandle to
// CreateEK.
var SigningEKRSATemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgRSA,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:             true,
		STClear:              false,
		FixedParent:          true,
		SensitiveDataOrigin:  true,
		UserWithAuth:         true,
		AdminWithPolicy:      true,
		NoDA:                 false,
		EncryptedDuplication: false,
		Restricted:           true,
		Decrypt:              false,
		SignEncrypt:          true,
	},
	AuthPolicy: tpm2.TPM2BDigest{
		Buffer: []byte{
			// TPM2_PolicySecret(RH_ENDORSEMENT): PolicyBSHA256
			0xCA, 0x3D, 0x0A, 0x99, 0xA2, 0xB9, 0x39, 0x06,
			0xF7, 0xA3, 0x34, 0x24, 0x14, 0xEF, 0xCF, 0xB3,
			0xA3, 0x85, 0xD4, 0x4C, 0xD1, 0xFD, 0x45, 0x90,
			0x89, 0xD1, 0x9B, 0x50, 0x71, 0xC0, 0xB7, 0xA0,
		},
	},
	Parameters: tpm2.NewTPMUPublicParms(
		tpm2.TPMAlgRSA,
		&tpm2.TPMSRSAParms{
			Symmetric: tpm2.TPMTSymDefObject{
				Algorithm: tpm2.TPMAlgNull,
			},
			Scheme: tpm2.TPMTRSAScheme{
				Scheme: tpm2.TPMAlgRSASSA,
				Details: tpm2.NewTPMUAsymScheme(
					tpm2.TPMAlgRSASSA,
					&tpm2.TPMSSigSchemeRSASSA{
						HashAlg: tpm2.TPMAlgSHA256,
					}),
			},
			KeyBits: 2048,
		},
	),
}

// QuoteReport is the raw output of a TPM2_Quote together with the PCR
// readings taken at quote time and the signing endorsement key certificate.
// All fields are TPM wire format or DER bytes, ready to forward as-is.
type QuoteReport struct {
	// Quoted is the marshaled TPM2B_ATTEST signed by the EK.
	Quoted []byte `json:"quoted"`
	// Signature is the marshaled TPMT_SIGNATURE over Quoted.
	Signature []byte  `json:"signature"`
	PCRInfo   PCRInfo `json:"pcrInfo"`
	// Cert is the DER-encoded signing EK certificate.
	Cert []byte `json:"cert"`
}

// PCRInfo carries the PCR readings that accompany a quote.
type PCRInfo struct {
	// PCRValues is the marshaled TPML_DIGEST of the SHA-256 bank, PCR 0-23.
	PCRValues []byte `json:"pcrValues"`
	// PCRSelectionOut is the marshaled TPML_PCR_SELECTION that was read.
	PCRSelectionOut []byte `json:"pcrSelectionOut"`
	// PCRUpdateCounter is the TPM PCR update counter at read time.
	PCRUpdateCounter uint32 `json:"pcrUpdateCounter"`
}

// PrimaryKeyInfo describes a persistent TPM key by its serialized name,
// qualified name, and public area, as raw TPM bytes.
type PrimaryKeyInfo struct {
	// Name is the marshaled TPM2B_NAME of the key.
	Name []byte `json:"name"`
	// QualifiedName is the marshaled TPM2B_NAME qualified by its parent hierarchy.
	QualifiedName []byte `json:"qualifiedName"`
	// OutPublic is the marshaled TPM2B_PUBLIC of the key.
	OutPublic []byte `json:"outPublic"`
}

// KeyName returns the TPM2B_NAME contents of Name.
func (p *PrimaryKeyInfo) KeyName() ([]byte, error) {
	name, err := tpm2.Unmarshal[tpm2.TPM2BName](p.Name)
	if err != nil {
		return nil, err
	}
	return name.Buffer, nil
}

// KeyQualifiedName returns the TPM2B_NAME contents of QualifiedName.
func (p *PrimaryKeyInfo) KeyQualifiedName() ([]byte, error) {
	qualifiedName, err := tpm2.Unmarshal[tpm2.TPM2BName](p.QualifiedName)
	if err != nil {
		return nil, err
	}
	return qualifiedName.Buffer, nil
}

// RSAPublicKey decodes OutPublic as an RSA public key.
func (p *PrimaryKeyInfo) RSAPublicKey() (*rsa.PublicKey, error) {
	ekOutPublic, err := tpm2.Unmarshal[tpm2.TPM2BPublic](p.OutPublic)
	if err != nil {
		return nil, err
	}
	ekPub, err := ekOutPublic.Contents()
	if err != nil {
		return nil, err
	}
	rsaDetail, err := ekPub.Parameters.RSADetail()
	if err != nil {
		return nil, err
	}
	rsaUnique, err := ekPub.Unique.RSA()
	if err != nil {
		return nil, err
	}
	rsaPub, err := tpm2.RSAPub(rsaDetail, rsaUnique)
	if err != nil {
		return nil, err
	}
	return rsaPub, nil
}

func isNVDefinedError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, tpm2.TPMRCNVDefined)
}

// chunkCount divides dataSize bytes into reads of at most bufMax bytes.
// Math runs in uint32 so the uint16 NV-data range cannot overflow.
func chunkCount(dataSize, bufMax uint32) (int, error) {
	if bufMax == 0 {
		return 0, errors.New("vtpm: chunkCount called with bufMax = 0")
	}
	if dataSize == 0 {
		return 0, nil
	}
	return int((dataSize + bufMax - 1) / bufMax), nil
}
