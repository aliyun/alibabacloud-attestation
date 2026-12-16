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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
)

const (
	// RSAKeySize is the size, in bits, of the ephemeral keys used by the
	// Recipient mechanism.
	RSAKeySize = 2048
)

// RSAKeyPair is an RSA key pair generated for the Recipient mechanism. The
// private key is sensitive; call ZeroPrivateKey when it is no longer needed.
type RSAKeyPair struct {
	// PublicKey is the public half, exported as SPKI when building a Recipient.
	PublicKey *rsa.PublicKey
	// PrivateKey is the private half, used only to unwrap CiphertextForRecipient.
	PrivateKey *rsa.PrivateKey
}

// GenerateRSAKeyPair generates a fresh RSA-2048 key pair from crypto/rand.
func GenerateRSAKeyPair() (*RSAKeyPair, error) {
	privKey, err := rsa.GenerateKey(rand.Reader, RSAKeySize)
	if err != nil {
		return nil, NewError(ErrCodeInvalidArgument, "Failed to generate RSA key pair", err)
	}

	return &RSAKeyPair{
		PublicKey:  &privKey.PublicKey,
		PrivateKey: privKey,
	}, nil
}

// ExportPublicKeyDER exports the public key in PKIX (SubjectPublicKeyInfo) DER
// form, which is the format bound into attestation documents.
func (k *RSAKeyPair) ExportPublicKeyDER() ([]byte, error) {
	derBytes, err := x509.MarshalPKIXPublicKey(k.PublicKey)
	if err != nil {
		return nil, NewError(ErrCodeInvalidArgument, "Failed to marshal public key", err)
	}
	return derBytes, nil
}

// ExportPublicKeyBase64 exports the public key as base64-encoded PKIX DER.
func (k *RSAKeyPair) ExportPublicKeyBase64() (string, error) {
	derBytes, err := k.ExportPublicKeyDER()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(derBytes), nil
}

// RSADecrypt decrypts RSAES-OAEP SHA-256 data, the scheme used for
// CiphertextForRecipient. Decryption failures return ErrCodeDecryptionFailed.
func RSADecrypt(privKey *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	if privKey == nil {
		return nil, NewError(ErrCodeInvalidArgument, "Private key is nil", nil)
	}

	if len(ciphertext) == 0 {
		return nil, NewError(ErrCodeInvalidArgument, "Ciphertext is empty", nil)
	}

	// Decrypt using OAEP (SHA-256)
	plaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privKey, ciphertext, nil)
	if err != nil {
		return nil, NewError(ErrCodeDecryptionFailed, "RSA decryption failed", err)
	}

	return plaintext, nil
}

// RSAEncrypt encrypts data using an RSA public key (OAEP SHA-256).
// It is the inverse of RSADecrypt and is exported so relying parties
// and tests can produce ciphertext for decryption inside an ECS
// attestation-enabled instance.
// Applications should prefer KMS Encrypt for encrypting data at rest.
// Failures inside crypto/rsa are returned as plain errors, not *KMSError.
func RSAEncrypt(pubKey *rsa.PublicKey, plaintext []byte) ([]byte, error) {
	if pubKey == nil {
		return nil, NewError(ErrCodeInvalidArgument, "Public key is nil", nil)
	}

	if len(plaintext) == 0 {
		return nil, NewError(ErrCodeInvalidArgument, "Plaintext is empty", nil)
	}

	// Encrypt using OAEP (SHA-256)
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pubKey, plaintext, nil)
	if err != nil {
		return nil, fmt.Errorf("RSA encryption failed: %w", err)
	}

	return ciphertext, nil
}

// ZeroMemory overwrites data with zeros, a best-effort way to shorten the
// lifetime of secrets in memory. Copies made elsewhere are not affected.
func ZeroMemory(data []byte) {
	if data == nil {
		return
	}
	for i := range data {
		data[i] = 0
	}
}

// ZeroPrivateKey overwrites the private exponent and primes and clears the
// precomputed values, leaving the key unusable. The public key is intact.
func ZeroPrivateKey(privKey *rsa.PrivateKey) {
	if privKey == nil {
		return
	}

	// Zero the critical parts of the private key
	if privKey.D != nil {
		privKey.D.SetInt64(0)
	}

	for _, prime := range privKey.Primes {
		if prime != nil {
			prime.SetInt64(0)
		}
	}

	privKey.Primes = nil
	privKey.Precomputed = rsa.PrecomputedValues{}
}
