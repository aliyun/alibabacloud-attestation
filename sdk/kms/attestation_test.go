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

package kms

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"testing"
)

// fakeAttester records the public key it receives and returns a fixed
// attestation document, so Recipient building can be tested without a real
// TEE.
type fakeAttester struct {
	document  []byte
	err       error
	calls     int
	publicKey *rsa.PublicKey
}

func (f *fakeAttester) Attest(publicKey *rsa.PublicKey) ([]byte, error) {
	f.calls++
	f.publicKey = publicKey
	if f.err != nil {
		return nil, f.err
	}
	document := f.document
	if document == nil {
		document = []byte(`{"quoted":"quoted"}`)
	}
	return document, nil
}

func TestGenerateRecipientRejectsBadInput(t *testing.T) {
	keyPair, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := GenerateRecipient(nil, keyPair, KEY_ENC_ALG_RSAES_OAEP_SHA_256); err == nil {
		t.Fatal("expected error for nil attester")
	}

	attester := &fakeAttester{}
	if _, err := GenerateRecipient(attester, nil, KEY_ENC_ALG_RSAES_OAEP_SHA_256); err == nil {
		t.Fatal("expected error for nil key pair")
	}
	if _, err := GenerateRecipient(attester, &RSAKeyPair{}, KEY_ENC_ALG_RSAES_OAEP_SHA_256); err == nil {
		t.Fatal("expected error for empty key pair")
	}

	recipient, err := GenerateRecipient(attester, keyPair, "RSAES_OAEP_SHA_1")
	var kmsErr *KMSError
	if recipient != nil || !errors.As(err, &kmsErr) || kmsErr.Code != ErrCodeInvalidArgument {
		t.Fatalf("expected no recipient and %s, got recipient=%v, err=%v", ErrCodeInvalidArgument, recipient, err)
	}
	if attester.calls != 0 {
		t.Fatalf("attester should not be called on invalid input, got %d calls", attester.calls)
	}
}

func TestGenerateRecipientUsesAttesterDocument(t *testing.T) {
	keyPair, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	document := []byte(`{"tee":"tdx","evidence":"evidence"}`)
	attester := &fakeAttester{document: document}

	recipient, err := GenerateRecipient(attester, keyPair, KEY_ENC_ALG_RSAES_OAEP_SHA_256)
	if err != nil {
		t.Fatalf("GenerateRecipient: %v", err)
	}
	if attester.calls != 1 {
		t.Fatalf("attester calls = %d, want 1", attester.calls)
	}
	if !samePublicKey(attester.publicKey, keyPair.PublicKey) {
		t.Fatal("attester did not receive the RSA public key")
	}
	if recipient.KeyEncryptionAlgorithm != KEY_ENC_ALG_RSAES_OAEP_SHA_256 {
		t.Fatalf("KeyEncryptionAlgorithm = %q", recipient.KeyEncryptionAlgorithm)
	}
	if !samePublicKey(recipient.boundPublicKey, keyPair.PublicKey) {
		t.Fatal("boundPublicKey does not match the RSA key pair")
	}
	gotDoc, err := base64.StdEncoding.DecodeString(recipient.AttestationDocument)
	if err != nil {
		t.Fatalf("decode AttestationDocument: %v", err)
	}
	if string(gotDoc) != string(document) {
		t.Fatalf("AttestationDocument = %q, want %q", gotDoc, document)
	}
}

func TestGenerateRecipientWrapsAttesterError(t *testing.T) {
	keyPair, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("attester unavailable")
	attester := &fakeAttester{err: cause}

	recipient, err := GenerateRecipient(attester, keyPair, KEY_ENC_ALG_RSAES_OAEP_SHA_256)
	var kmsErr *KMSError
	if recipient != nil || !errors.As(err, &kmsErr) || kmsErr.Code != ErrCodeAttestationFailed {
		t.Fatalf("expected no recipient and %s, got recipient=%v, err=%v", ErrCodeAttestationFailed, recipient, err)
	}
	if !errors.Is(err, cause) {
		t.Fatalf("expected wrapped cause, got %v", err)
	}
}

func TestDecryptWithRecipientUnwrapsCiphertextForRecipient(t *testing.T) {
	keyPair, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := RSAEncrypt(keyPair.PublicKey, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeOpenAPI{response: map[string]interface{}{
		"body": map[string]interface{}{
			"CiphertextForRecipient": base64.StdEncoding.EncodeToString(ct),
			"KeyId":                  "key-xxx",
			"KeyVersionId":           "v1",
			"RequestId":              "req-1",
		},
	}}
	attester := &fakeAttester{}
	c := newTestClient(t, fake)
	c.config.Attester = attester
	c.generateKeyPair = func() (*RSAKeyPair, error) { return keyPair, nil }

	resp, err := c.Decrypt(context.Background(), &DecryptRequest{
		CiphertextBlob: "Y2lwaGVy",
		UseRecipient:   true,
	})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if want := base64.StdEncoding.EncodeToString([]byte("hello")); resp.Plaintext != want {
		t.Fatalf("Plaintext = %q, want %q", resp.Plaintext, want)
	}
	if attester.calls != 1 {
		t.Fatalf("attester calls = %d, want 1", attester.calls)
	}
	if fake.lastReq.Query["Recipient"] == nil || *fake.lastReq.Query["Recipient"] == "" {
		t.Fatal("Recipient parameter was not sent to KMS")
	}
}

func samePublicKey(a, b *rsa.PublicKey) bool {
	return a != nil && b != nil && a.N.Cmp(b.N) == 0 && a.E == b.E
}
