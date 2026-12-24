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

package factory

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/keychain"
	"github.com/spf13/viper"
	"github.com/zalando/go-keyring"
)

func TestWithKeychainSecret(t *testing.T) {
	t.Parallel()
	errLocked := errors.New("keychain is locked")

	tests := []struct {
		name       string
		cfg        config.Config
		stored     map[string]string // keychain account -> secret
		getErr     error
		wantSecret string
		wantErr    error
		wantReads  int
	}{
		{
			name:       "keychain store reads the section's account",
			cfg:        config.Config{ClientID: "id", CredentialStore: "keychain", SecretSection: "eu"},
			stored:     map[string]string{"falcon": "global", "eu": "eu-secret"},
			wantSecret: "eu-secret", wantReads: 1,
		},
		{
			name:       "a secret already set wins",
			cfg:        config.Config{ClientID: "id", ClientSecret: "from-flag", CredentialStore: "keychain", SecretSection: "falcon"},
			getErr:     errLocked,
			wantSecret: "from-flag",
		},
		{
			name:   "file store never reads the keychain",
			cfg:    config.Config{ClientID: "id", CredentialStore: "file", SecretSection: "falcon"},
			getErr: errLocked,
		},
		{
			name:   "no store never reads the keychain",
			cfg:    config.Config{ClientID: "id", SecretSection: "falcon"},
			getErr: errLocked,
		},
		{
			name:   "no client ID never reads the keychain",
			cfg:    config.Config{CredentialStore: "keychain", SecretSection: "falcon"},
			getErr: errLocked,
		},
		{
			name:    "keychain errors are returned",
			cfg:     config.Config{ClientID: "id", CredentialStore: "keychain", SecretSection: "falcon"},
			getErr:  errLocked,
			wantErr: errLocked, wantReads: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			reads := 0
			get := func(account string) (string, error) {
				reads++
				if tt.getErr != nil {
					return "", tt.getErr
				}
				if s, ok := tt.stored[account]; ok {
					return s, nil
				}
				return "", keychain.ErrNotFound
			}

			cfg, err := withKeychainSecret(tt.cfg, get)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("withKeychainSecret() error = %v, want %v", err, tt.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "falcon auth config") {
				t.Errorf("error = %q, want it to say how to fix it", err)
			}
			if cfg.ClientSecret != tt.wantSecret {
				t.Errorf("ClientSecret = %q, want %q", cfg.ClientSecret, tt.wantSecret)
			}
			if reads != tt.wantReads {
				t.Errorf("keychain reads = %d, want %d", reads, tt.wantReads)
			}
		})
	}
}

// TestAPIConfigMemberCID checks that the FalconClient config keeps the member
// CID and the ParentFalconClient config clears it.
func TestAPIConfigMemberCID(t *testing.T) {
	t.Parallel()

	const child = "0123456789abcdef0123456789abcdef"
	f := &Factory{Config: func() (config.Config, error) {
		return config.Config{ClientID: "id", ClientSecret: "secret", MemberCID: child}, nil
	}}

	for _, tt := range []struct {
		name       string
		parentOnly bool
		want       string
	}{
		{name: "member client", want: child},
		{name: "parent client", parentOnly: true, want: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := apiConfig(f, "test", tt.parentOnly)
			if err != nil {
				t.Fatalf("apiConfig() error = %v", err)
			}
			if cfg.MemberCID != tt.want {
				t.Errorf("MemberCID = %q, want %q", cfg.MemberCID, tt.want)
			}
		})
	}
}

// TestConfigFuncReadsKeychainOnce checks that a command that builds several
// clients reads the keychain once.
func TestConfigFuncReadsKeychainOnce(t *testing.T) {
	keyring.MockInit()
	if err := keyring.Set(keychain.Service, "falcon", "secret"); err != nil {
		t.Fatal(err)
	}
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("profile", "falcon")
	viper.Set("falcon.client_id", "id")
	viper.Set("falcon.credential_store", "keychain")

	cfgFn := configFunc()
	if cfg, err := cfgFn(); err != nil || cfg.ClientSecret != "secret" {
		t.Fatalf("first Config() = %q, %v; want the keychain secret", cfg.ClientSecret, err)
	}
	// Lock the keychain: a second read would now fail.
	keyring.MockInitWithError(errors.New("keychain is locked"))
	if cfg, err := cfgFn(); err != nil || cfg.ClientSecret != "secret" {
		t.Fatalf("second Config() = %q, %v; want the remembered secret", cfg.ClientSecret, err)
	}
}

// TestIOStreamsAgent checks that a set AI_AGENT, whatever its value, makes
// the streams show hints on a pipe, and that an unset or empty one doesn't.
func TestIOStreamsAgent(t *testing.T) {
	tests := []struct {
		name  string
		value string
		set   bool
		want  bool
	}{
		{name: "unset"},
		{name: "empty", set: true},
		{name: "claude code", value: "claude-code_2-1-323_agent", set: true, want: true},
		{name: "any value", value: "x", set: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AI_AGENT", tt.value)
			if !tt.set {
				os.Unsetenv("AI_AGENT") //nolint:errcheck // t.Setenv restores it.
			}
			ios := ioStreams()
			ios.Out = &strings.Builder{} // a pipe, whatever the test's stdout is
			if got := ios.ShowHints(); got != tt.want {
				t.Errorf("ShowHints() = %v, want %v", got, tt.want)
			}
		})
	}
}
