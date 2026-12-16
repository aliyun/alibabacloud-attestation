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

//go:build !linux

package vtpm

import (
	"errors"

	"github.com/google/go-tpm/tpm2"
)

// ErrUnsupportedPlatform is returned by NewTPMGuest and every TPMGuest
// method on platforms without a vTPM driver. It lets callers degrade
// gracefully instead of trapping into a panic.
var ErrUnsupportedPlatform = errors.New("vtpm: vTPM access is not supported on this platform")

// TPMGuest is a handle to the ECS instance vTPM. On non-Linux platforms
// it is an empty stub: NewTPMGuest returns ErrUnsupportedPlatform and
// every method returns that error.
type TPMGuest struct{}

// NewTPMGuest returns ErrUnsupportedPlatform because vTPM access is
// only available on Linux ECS attestation-enabled guests.
func NewTPMGuest() (*TPMGuest, error) {
	return nil, ErrUnsupportedPlatform
}

// Close is a no-op on non-Linux platforms.
func (t *TPMGuest) Close() error { return nil }

// CreateEK returns ErrUnsupportedPlatform on non-Linux platforms.
func (t *TPMGuest) CreateEK(_ tpm2.TPMTPublic, _ tpm2.TPMHandle) error {
	return ErrUnsupportedPlatform
}

// GetQuote returns ErrUnsupportedPlatform on non-Linux platforms.
func (t *TPMGuest) GetQuote(_ tpm2.TPMHandle, _ []byte) (*QuoteReport, error) {
	return nil, ErrUnsupportedPlatform
}

// GetPrimaryKeyInfo returns ErrUnsupportedPlatform on non-Linux platforms.
func (t *TPMGuest) GetPrimaryKeyInfo(_ tpm2.TPMHandle) (*PrimaryKeyInfo, error) {
	return nil, ErrUnsupportedPlatform
}

// ReadNV returns ErrUnsupportedPlatform on non-Linux platforms.
func (t *TPMGuest) ReadNV(_ tpm2.TPMHandle) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}
