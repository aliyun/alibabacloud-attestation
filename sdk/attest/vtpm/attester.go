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
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/go-tpm/tpm2"
)

const (
	digestAlgSHA256 = "sha256"
	attestationTTL  = 12 * 3600
)

// extendUserData is the additional user data bound into the KMS
// AttestationDocument. It binds the recipient's RSA public key to a
// short-lived attestation; its JSON encoding is hashed into the quote's
// qualifying data.
type extendUserData struct {
	Aud       string `json:"aud"`
	Iat       int64  `json:"iat"`
	Exp       int64  `json:"exp"`
	Ver       string `json:"ver"`
	DigestAlg string `json:"digestAlg"`
	PubKey    string `json:"pubKey"`
}

// attestationDocument is the Aliyun_Enclave AttestationDocument built by
// Attester and sent to KMS inside a Recipient.
type attestationDocument struct {
	QuoteReport
	ExtendUserData string `json:"extendUserData"`
}

// quoteGuest is the subset of TPMGuest used by Attester. It lets tests
// substitute a fake guest.
type quoteGuest interface {
	Close() error
	CreateEK(tpm2.TPMTPublic, tpm2.TPMHandle) error
	GetQuote(tpm2.TPMHandle, []byte) (*QuoteReport, error)
}

// Attester produces KMS attestation documents for the ECS instance vTPM. It
// satisfies the KMS client's Attester interface structurally.
type Attester struct {
	newGuest func() (quoteGuest, error)
}

// NewAttester returns an Attester backed by the ECS instance vTPM.
func NewAttester() *Attester {
	return &Attester{newGuest: func() (quoteGuest, error) { return NewTPMGuest() }}
}

// Attest opens the ECS instance vTPM, ensures the signing EK exists at
// SigningEKRSAHandle, and builds a KMS AttestationDocument bound to publicKey.
// It returns the serialized AttestationDocument. Each call opens and closes
// its own vTPM handle, so it is safe to call concurrently, though the vTPM
// serialises the TPM commands.
func (a *Attester) Attest(publicKey *rsa.PublicKey) ([]byte, error) {
	if publicKey == nil {
		return nil, fmt.Errorf("public key is nil")
	}
	pubKeyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}

	now := time.Now().Unix()
	extendUserData := extendUserData{
		Aud:       "kms",
		Iat:       now,
		Exp:       now + attestationTTL,
		Ver:       "v1",
		DigestAlg: digestAlgSHA256,
		PubKey:    base64.StdEncoding.EncodeToString(pubKeyDER),
	}
	extendUserDataJSON, err := json.Marshal(extendUserData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal ExtendUserData: %w", err)
	}
	nonce := sha256.Sum256(extendUserDataJSON)

	newGuest := a.newGuest
	if newGuest == nil {
		newGuest = func() (quoteGuest, error) { return NewTPMGuest() }
	}
	tpmGuest, err := newGuest()
	if err != nil {
		return nil, fmt.Errorf("failed to create TPM guest: %w", err)
	}
	defer tpmGuest.Close()

	if err := tpmGuest.CreateEK(SigningEKRSATemplate, SigningEKRSAHandle); err != nil {
		return nil, fmt.Errorf("failed to create/ensure EK: %w", err)
	}

	quote, err := tpmGuest.GetQuote(SigningEKRSAHandle, nonce[:])
	if err != nil {
		return nil, fmt.Errorf("failed to get ECS attestation quote: %w", err)
	}
	if quote == nil {
		return nil, fmt.Errorf("attestation quote is nil")
	}

	document, err := json.Marshal(attestationDocument{
		QuoteReport:    *quote,
		ExtendUserData: base64.StdEncoding.EncodeToString(extendUserDataJSON),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal AttestationDocument: %w", err)
	}
	return document, nil
}
