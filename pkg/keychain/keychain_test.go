// Copyright (c) 2026 CrowdStrike, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package keychain

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

var errLocked = errors.New("keychain is locked")

// The tests share go-keyring's global mock, so none of them run in parallel.

func TestGet(t *testing.T) {
	tests := []struct {
		name    string
		mockErr error
		stored  map[string]string
		account string
		want    string
		wantErr error
	}{
		{name: "stored secret", stored: map[string]string{"prod": "s3cret"}, account: "prod", want: "s3cret"},
		{name: "accounts don't share secrets", stored: map[string]string{"prod": "s3cret"}, account: "dev", wantErr: ErrNotFound},
		{name: "nothing stored", account: "falcon", wantErr: ErrNotFound},
		{name: "no secret store on this platform", mockErr: keyring.ErrUnsupportedPlatform, account: "prod", wantErr: keyring.ErrUnsupportedPlatform},
		{name: "locked keychain", mockErr: errLocked, account: "prod", wantErr: errLocked},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyring.MockInit()
			for account, secret := range tt.stored {
				if err := keyring.Set(Service, account, secret); err != nil {
					t.Fatalf("seed keyring: %v", err)
				}
			}
			if tt.mockErr != nil {
				keyring.MockInitWithError(tt.mockErr)
			}

			got, err := Get(tt.account)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Get() error = %v, want %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("Get() = %q, want %q", got, tt.want)
			}
			if err != nil && !strings.Contains(err.Error(), tt.account) {
				t.Errorf("Get() error = %q, want it to name the account %q", err, tt.account)
			}
		})
	}
}

func TestSetAndDelete(t *testing.T) {
	keyring.MockInit()
	if err := Set("prod", "s3cret"); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if got, err := keyring.Get(Service, "prod"); err != nil || got != "s3cret" {
		t.Fatalf("stored secret = %q, %v; want s3cret", got, err)
	}
	if err := Set("prod", "n3w"); err != nil {
		t.Fatalf("Set() replacing a secret: %v", err)
	}
	if got, _ := keyring.Get(Service, "prod"); got != "n3w" {
		t.Errorf("stored secret = %q after Set, want it replaced", got)
	}

	if err := Delete("prod"); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, err := keyring.Get(Service, "prod"); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("secret still stored after Delete: %v", err)
	}
	if err := Delete("prod"); err != nil {
		t.Errorf("Delete() of a missing secret = %v, want nil", err)
	}

	keyring.MockInitWithError(errLocked)
	if err := Set("prod", "s3cret"); !errors.Is(err, errLocked) {
		t.Errorf("Set() error = %v, want %v", err, errLocked)
	}
	if err := Delete("prod"); !errors.Is(err, errLocked) {
		t.Errorf("Delete() error = %v, want %v", err, errLocked)
	}
}

func TestTimeout(t *testing.T) {
	prev := Timeout
	Timeout = 10 * time.Millisecond
	t.Cleanup(func() { Timeout = prev })

	release := make(chan struct{})
	defer close(release)
	err := withTimeout(func() error { <-release; return nil })
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("withTimeout() = %v, want a timeout error", err)
	}

	if err := withTimeout(func() error { return errLocked }); !errors.Is(err, errLocked) {
		t.Errorf("withTimeout() = %v, want fn's own error", err)
	}
}
