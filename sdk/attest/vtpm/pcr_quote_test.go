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

//go:build linux

package vtpm

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"os"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

var attestationPCRs = []int{
	0, 1, 2, 3, 4, 5, 6, 7,
	8, 9, 10, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23,
}

// TestReadPCRAndBuildQuote is a manual, hardware-dependent entry point that
// exercises the full "read vTPM PCRs and pack them into a quote" flow against
// a real ECS instance vTPM. It is skipped unless RUN_VTPM_QUOTE=1 is set,
// because it needs /dev/tpm* and a provisioned signing EK that only exist
// inside an Alibaba Cloud ECS instance vTPM.
//
// Run it from the sdk/attest/vtpm module directory with:
//
//	RUN_VTPM_QUOTE=1 go test -run TestReadPCRAndBuildQuote -v .
func TestReadPCRAndBuildQuote(t *testing.T) {
	if os.Getenv("RUN_VTPM_QUOTE") != "1" {
		t.Skip("set RUN_VTPM_QUOTE=1 to run against a real ECS instance vTPM")
	}

	// 1. Open the vTPM.
	guest, err := NewTPMGuest()
	if err != nil {
		t.Fatalf("open vTPM: %v", err)
	}
	defer guest.Close()

	// 2. Ensure the signing endorsement key exists at its persistent handle.
	//    CreateEK is idempotent, so this is safe to call every run.
	if err := guest.CreateEK(SigningEKRSATemplate, SigningEKRSAHandle); err != nil {
		t.Fatalf("create/ensure signing EK: %v", err)
	}

	// 3. Bind the quote to a fresh nonce (QualifyingData). A real relying
	//    party supplies this; here we hash a fixed label for reproducibility.
	nonce := sha256.Sum256([]byte("uki-pcr-measurer demo nonce"))

	// 4. Read the PCRs and pack them together with the signed quote and the
	//    EK certificate into a QuoteReport.
	report, err := guest.GetQuote(SigningEKRSAHandle, nonce[:])
	if err != nil {
		t.Fatalf("get quote: %v", err)
	}

	// 5. Decode the packed PCR digests and pair them with the selected PCR
	//    indexes 0 through 23.
	digests, err := tpm2.Unmarshal[tpm2.TPMLDigest](report.PCRInfo.PCRValues)
	if err != nil {
		t.Fatalf("unmarshal PCR digests: %v", err)
	}
	if len(digests.Digests) != len(attestationPCRs) {
		t.Fatalf("got %d PCR digests, want %d (one per selected PCR)",
			len(digests.Digests), len(attestationPCRs))
	}

	t.Logf("PCR update counter: %d", report.PCRInfo.PCRUpdateCounter)
	for i, pcr := range attestationPCRs {
		value := digests.Digests[i].Buffer
		t.Logf("PCR[%d] (SHA256) = %s", pcr, hex.EncodeToString(value))
		if len(value) != sha256.Size {
			t.Errorf("PCR[%d] length = %d, want %d", pcr, len(value), sha256.Size)
		}
	}

	// 6. Decode the packed report into human-readable plaintext instead of the
	//    base64-wrapped binary that JSON would emit. None of these fields is
	//    encrypted: base64 is only a text encoding, so we can parse the raw TPM
	//    structures and the X.509 EK certificate directly.

	// 6a. The quote body is a TPM2B_ATTEST wrapping a TPMS_ATTEST.
	attest2B, err := tpm2.Unmarshal[tpm2.TPM2BAttest](report.Quoted)
	if err != nil {
		t.Fatalf("unmarshal TPM2B_ATTEST: %v", err)
	}
	attestBody, err := attest2B.Contents()
	if err != nil {
		t.Fatalf("decode TPMS_ATTEST: %v", err)
	}
	t.Logf("Quoted (TPMS_ATTEST):")
	t.Logf("  Magic            = 0x%08x (TPM_GENERATED_VALUE=%v)",
		uint32(attestBody.Magic), attestBody.Magic == tpm2.TPMGeneratedValue)
	t.Logf("  Type             = 0x%04x (ATTEST_QUOTE=%v)",
		uint16(attestBody.Type), attestBody.Type == tpm2.TPMSTAttestQuote)
	t.Logf("  QualifiedSigner  = %s", hex.EncodeToString(attestBody.QualifiedSigner.Buffer))
	t.Logf("  ExtraData(nonce) = %s (matches request nonce=%v)",
		hex.EncodeToString(attestBody.ExtraData.Buffer),
		hex.EncodeToString(attestBody.ExtraData.Buffer) == hex.EncodeToString(nonce[:]))
	t.Logf("  Clock            = %d ms", attestBody.ClockInfo.Clock)
	t.Logf("  ResetCount       = %d", attestBody.ClockInfo.ResetCount)
	t.Logf("  RestartCount     = %d", attestBody.ClockInfo.RestartCount)
	t.Logf("  FirmwareVersion  = 0x%016x", attestBody.FirmwareVersion)
	if quoteInfo, qerr := attestBody.Attested.Quote(); qerr == nil {
		t.Logf("  PCRDigest        = %s", hex.EncodeToString(quoteInfo.PCRDigest.Buffer))
	}

	// 6b. The signature is a TPMT_SIGNATURE; this EK signs with RSASSA/SHA256.
	sig, err := tpm2.Unmarshal[tpm2.TPMTSignature](report.Signature)
	if err != nil {
		t.Fatalf("unmarshal TPMT_SIGNATURE: %v", err)
	}
	t.Logf("Signature:")
	t.Logf("  Algorithm        = 0x%04x (RSASSA=%v)",
		uint16(sig.SigAlg), sig.SigAlg == tpm2.TPMAlgRSASSA)
	if rsaSig, serr := sig.Signature.RSASSA(); serr == nil {
		t.Logf("  HashAlg          = 0x%04x (SHA256=%v)",
			uint16(rsaSig.Hash), rsaSig.Hash == tpm2.TPMAlgSHA256)
		t.Logf("  Signature (%d B) = %s",
			len(rsaSig.Sig.Buffer), hex.EncodeToString(rsaSig.Sig.Buffer))
	}

	// 6c. The EK certificate is a plain X.509 (DER) credential.
	cert, err := x509.ParseCertificate(report.Cert)
	if err != nil {
		t.Fatalf("parse EK certificate: %v", err)
	}
	t.Logf("EK Certificate (X.509):")
	t.Logf("  Subject          = %s", cert.Subject)
	t.Logf("  Issuer           = %s", cert.Issuer)
	t.Logf("  SerialNumber     = %s", cert.SerialNumber)
	t.Logf("  NotBefore        = %s", cert.NotBefore)
	t.Logf("  NotAfter         = %s", cert.NotAfter)
	t.Logf("  SignatureAlg     = %s", cert.SignatureAlgorithm)
	t.Logf("  PublicKeyAlg     = %s", cert.PublicKeyAlgorithm)

	// Sanity: the packed report must carry a quote, a signature and a cert.
	if len(report.Quoted) == 0 {
		t.Error("packed report has empty Quoted")
	}
	if len(report.Signature) == 0 {
		t.Error("packed report has empty Signature")
	}
	if len(report.Cert) == 0 {
		t.Error("packed report has empty EK Cert")
	}
}
