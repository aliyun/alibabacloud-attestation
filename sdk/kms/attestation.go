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
	"encoding/base64"
	"fmt"
)

// GenerateRecipient produces a KMS Recipient parameter that binds the given
// RSA public key to fresh attestation evidence from attester. The returned
// Recipient is meant to be sent verbatim to KMS as the Recipient field of a
// Decrypt/GenerateDataKey call.
//
// keyEncryptionAlg must be KEY_ENC_ALG_RSAES_OAEP_SHA_256. A nil attester, nil
// key or another algorithm returns ErrCodeInvalidArgument; an attester failure
// returns ErrCodeAttestationFailed with the cause in KMSError.Err.
//
// attester receives the RSA public key and returns the serialized TEE-specific
// attestation document. This function leaves rsaKeyPair untouched.
func GenerateRecipient(attester Attester, rsaKeyPair *RSAKeyPair, keyEncryptionAlg KeyEncryptionAlgorithm) (*Recipient, error) {
	if attester == nil {
		return nil, NewError(ErrCodeInvalidArgument, "Attester is nil", nil)
	}
	if rsaKeyPair == nil || rsaKeyPair.PublicKey == nil {
		return nil, NewError(ErrCodeInvalidArgument, "RSA key pair is nil", nil)
	}
	if keyEncryptionAlg != KEY_ENC_ALG_RSAES_OAEP_SHA_256 {
		return nil, NewError(ErrCodeInvalidArgument, fmt.Sprintf("Unsupported key encryption algorithm %q; expected %q", keyEncryptionAlg, KEY_ENC_ALG_RSAES_OAEP_SHA_256), nil)
	}

	attestationDocument, err := attester.Attest(rsaKeyPair.PublicKey)
	if err != nil {
		return nil, NewError(ErrCodeAttestationFailed, "Failed to get attestation report", err)
	}
	if len(attestationDocument) == 0 {
		return nil, NewError(ErrCodeAttestationFailed, "Attester returned an empty attestation document", nil)
	}

	// Build Recipient. boundPublicKey records the RSA public key the
	// attestation was sealed with, so callers can later assert that the
	// matching private key is being used to decrypt CiphertextForRecipient.
	recipient := &Recipient{
		AttestationDocument:    base64.StdEncoding.EncodeToString(attestationDocument),
		KeyEncryptionAlgorithm: keyEncryptionAlg,
		boundPublicKey:         rsaKeyPair.PublicKey,
	}

	return recipient, nil
}
