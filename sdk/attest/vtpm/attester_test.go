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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

type fakeGuest struct {
	createEKPublic tpm2.TPMTPublic
	createEKHandle tpm2.TPMHandle
	createEK       int
	quoteHandle    tpm2.TPMHandle
	quoteData      []byte
	getQuote       int
	closed         int
	quote          *QuoteReport
	createEKErr    error
	getQuoteErr    error
}

func (f *fakeGuest) Close() error {
	f.closed++
	return nil
}

func (f *fakeGuest) CreateEK(public tpm2.TPMTPublic, handle tpm2.TPMHandle) error {
	f.createEK++
	f.createEKPublic = public
	f.createEKHandle = handle
	return f.createEKErr
}

func (f *fakeGuest) GetQuote(handle tpm2.TPMHandle, data []byte) (*QuoteReport, error) {
	f.getQuote++
	f.quoteHandle = handle
	f.quoteData = append([]byte(nil), data...)
	if f.getQuoteErr != nil {
		return nil, f.getQuoteErr
	}
	return f.quote, nil
}

func testPublicKey(t *testing.T) *rsa.PublicKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &key.PublicKey
}

func TestAttesterAttest(t *testing.T) {
	publicKey := testPublicKey(t)
	guest := &fakeGuest{quote: &QuoteReport{
		Quoted:    []byte("quoted"),
		Signature: []byte("signature"),
		PCRInfo: PCRInfo{
			PCRValues:        []byte("pcr-values"),
			PCRSelectionOut:  []byte("pcr-selection"),
			PCRUpdateCounter: 7,
		},
		Cert: []byte("cert"),
	}}
	attester := &Attester{newGuest: func() (quoteGuest, error) { return guest, nil }}

	document, err := attester.Attest(publicKey)
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	var doc attestationDocument
	if err := json.Unmarshal(document, &doc); err != nil {
		t.Fatalf("unmarshal AttestationDocument: %v", err)
	}
	if string(doc.Quoted) != "quoted" || string(doc.Signature) != "signature" ||
		string(doc.Cert) != "cert" || doc.PCRInfo.PCRUpdateCounter != 7 {
		t.Fatalf("unexpected AttestationDocument: %+v", doc)
	}

	extendJSON, err := base64.StdEncoding.DecodeString(doc.ExtendUserData)
	if err != nil {
		t.Fatalf("decode ExtendUserData: %v", err)
	}
	var extend extendUserData
	if err := json.Unmarshal(extendJSON, &extend); err != nil {
		t.Fatalf("unmarshal ExtendUserData: %v", err)
	}
	pubKeyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	if extend.Aud != "kms" || extend.Ver != "v1" || extend.DigestAlg != digestAlgSHA256 ||
		extend.PubKey != base64.StdEncoding.EncodeToString(pubKeyDER) {
		t.Fatalf("unexpected ExtendUserData: %+v", extend)
	}
	if extend.Exp-extend.Iat != attestationTTL {
		t.Fatalf("ExtendUserData validity = %d, want %d", extend.Exp-extend.Iat, attestationTTL)
	}

	if guest.createEK != 1 || guest.createEKHandle != SigningEKRSAHandle || guest.createEKPublic.Type != SigningEKRSATemplate.Type {
		t.Fatalf("unexpected CreateEK call: %+v", guest)
	}
	wantNonce := sha256.Sum256(extendJSON)
	if guest.getQuote != 1 || guest.quoteHandle != SigningEKRSAHandle || string(guest.quoteData) != string(wantNonce[:]) {
		t.Fatalf("unexpected GetQuote call: %+v", guest)
	}
	if guest.closed != 1 {
		t.Fatalf("Close called %d times, want 1", guest.closed)
	}
}

func TestAttesterAttestErrors(t *testing.T) {
	publicKey := testPublicKey(t)
	cause := errors.New("tpm failed")
	tests := []struct {
		name  string
		guest *fakeGuest
	}{
		{"create EK", &fakeGuest{createEKErr: cause}},
		{"get quote", &fakeGuest{getQuoteErr: cause}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attester := &Attester{newGuest: func() (quoteGuest, error) { return tt.guest, nil }}
			document, err := attester.Attest(publicKey)
			if document != nil || !errors.Is(err, cause) {
				t.Fatalf("got document=%v err=%v, want nil and %v", document, err, cause)
			}
			if tt.guest.closed != 1 {
				t.Fatalf("Close called %d times, want 1", tt.guest.closed)
			}
		})
	}
}
