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

package config

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/crowdstrike/falcon-cli/pkg/keychain"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/zalando/go-keyring"
)

const testSecret = "do-not-print-me"

// TestConfigRunCredentialStore runs auth config without a terminal against a
// fake OS keychain. The tests share go-keyring's global mock, so none of
// them run in parallel.
func TestConfigRunCredentialStore(t *testing.T) {
	errLocked := errors.New("keychain is locked")

	tests := []struct {
		name     string
		selector string
		args     []string
		existing string            // config.yaml before the run; "" means none
		stored   map[string]string // keychain before the run
		mockErr  error             // keychain error during the run
		want     string            // config.yaml after the run
		wantKeys map[string]string // keychain after the run
		wantErr  string
	}{
		{
			name: "file is the default", args: []string{"--client-id", "id", "--client-secret", testSecret},
			want:     "falcon:\n  client_id: id\n  client_secret: " + testSecret + "\n",
			wantKeys: map[string]string{},
		},
		{
			name: "keychain", args: []string{"--client-id", "id", "--client-secret", testSecret, "--credential-store", "keychain"},
			want:     "falcon:\n  client_id: id\n  credential_store: keychain\n",
			wantKeys: map[string]string{"falcon": testSecret},
		},
		{
			name: "store name in any case", args: []string{"--client-secret", testSecret, "--credential-store", "KeyChain"},
			want:     "falcon:\n  credential_store: keychain\n",
			wantKeys: map[string]string{"falcon": testSecret},
		},
		{
			name: "profile account is lower case", selector: "EU", args: []string{"--client-secret", testSecret, "--credential-store", "keychain"},
			want:     "EU:\n  credential_store: keychain\n",
			wantKeys: map[string]string{"eu": testSecret},
		},
		{
			name: "a section keeps its keychain store", args: []string{"--client-secret", "n3w"},
			existing: "falcon:\n  client_id: id\n  credential_store: keychain\n",
			stored:   map[string]string{"falcon": "old"},
			want:     "falcon:\n  client_id: id\n  credential_store: keychain\n",
			wantKeys: map[string]string{"falcon": "n3w"},
		},
		{
			name: "other settings leave the secret alone", args: []string{"--cloud", "eu-1"},
			existing: "falcon:\n  client_id: id\n  credential_store: keychain\n",
			stored:   map[string]string{"falcon": "old"}, mockErr: errLocked,
			want: "falcon:\n  client_id: id\n  credential_store: keychain\n  cloud: eu-1\n",
		},
		{
			name: "move a file secret to the keychain", args: []string{"--credential-store", "keychain"},
			existing: "falcon:\n  client_id: id\n  client_secret: " + testSecret + "\n",
			want:     "falcon:\n  client_id: id\n  credential_store: keychain\n",
			wantKeys: map[string]string{"falcon": testSecret},
		},
		{
			name: "move a keychain secret to the file", args: []string{"--credential-store", "file"},
			existing: "falcon:\n  client_id: id\n  credential_store: keychain\n",
			stored:   map[string]string{"falcon": testSecret, "eu": "other"},
			want:     "falcon:\n  client_id: id\n  client_secret: " + testSecret + "\n",
			wantKeys: map[string]string{"eu": "other"},
		},
		{
			name: "blank profile secret inherits and deletes the entry", selector: "eu", args: []string{"--client-secret", ""},
			existing: "falcon:\n  client_id: id\neu:\n  cloud: eu-1\n  credential_store: keychain\n",
			stored:   map[string]string{"eu": testSecret, "falcon": "global"},
			want:     "falcon:\n  client_id: id\neu:\n  cloud: eu-1\n",
			wantKeys: map[string]string{"falcon": "global"},
		},
		{
			name: "nothing to move", args: []string{"--credential-store", "keychain"},
			existing: "falcon:\n  client_id: id\n",
			wantErr:  "has no client secret to move",
		},
		{
			name: "keychain failure writes nothing", args: []string{"--client-id", "id", "--client-secret", testSecret, "--credential-store", "keychain"},
			existing: "falcon:\n  cloud: us-1\n", mockErr: errLocked,
			wantErr: "keychain is locked",
		},
		{
			name: "moving from a missing entry fails", args: []string{"--credential-store", "file"},
			existing: "falcon:\n  client_id: id\n  credential_store: keychain\n",
			wantErr:  "no client secret in the OS keychain",
		},
		{name: "unknown store", args: []string{"--cloud", "us-1", "--credential-store", "bogus"}, wantErr: `--credential-store "bogus"`},

		// The vault store saves where the vault is, and never a secret.
		{
			name: "the vault store with its settings", args: []string{"--credential-store", "vault", "--aws-secret-name", "falcon", "--aws-secret-region", "us-east-1"},
			want:     "falcon:\n  credential_store: vault\n  aws_secret_name: falcon\n  aws_secret_region: us-east-1\n",
			wantKeys: map[string]string{},
		},
		{
			name: "move a file secret to a vault", args: []string{"--credential-store", "vault", "--gcp-project-id", "proj"},
			existing: "falcon:\n  client_id: id\n  client_secret: " + testSecret + "\n",
			want:     "falcon:\n  client_id: id\n  credential_store: vault\n  gcp_project_id: proj\n",
		},
		{
			name: "move a keychain secret to a vault deletes the entry", args: []string{"--credential-store", "vault", "--azure-vault-name", "kv"},
			existing: "falcon:\n  client_id: id\n  credential_store: keychain\n",
			stored:   map[string]string{"falcon": testSecret},
			want:     "falcon:\n  client_id: id\n  credential_store: vault\n  azure_vault_name: kv\n",
			wantKeys: map[string]string{},
		},
		{
			name: "switching provider drops the old vault", args: []string{"--oci-vault-name", "v", "--oci-compartment-id", "c"},
			existing: "falcon:\n  credential_store: vault\n  aws_secret_name: falcon\n  aws_secret_region: us-east-1\n",
			want:     "falcon:\n  credential_store: vault\n  oci_vault_name: v\n  oci_compartment_id: c\n",
		},
		{
			name: "a vault flag keeps the provider's other settings", args: []string{"--aws-secret-name", "other"},
			existing: "falcon:\n  credential_store: vault\n  aws_secret_name: falcon\n  aws_secret_region: us-east-1\n",
			want:     "falcon:\n  credential_store: vault\n  aws_secret_name: other\n  aws_secret_region: us-east-1\n",
		},
		{
			name: "a vault section keeps its store", args: []string{"--cloud", "eu-1"},
			existing: "falcon:\n  credential_store: vault\n  gcp_project_id: proj\n",
			want:     "falcon:\n  credential_store: vault\n  gcp_project_id: proj\n  cloud: eu-1\n",
		},
		{
			name: "leaving a vault drops its settings", args: []string{"--client-secret", testSecret, "--credential-store", "file"},
			existing: "falcon:\n  credential_store: vault\n  gcp_project_id: proj\n",
			want:     "falcon:\n  client_secret: " + testSecret + "\n",
		},
		{
			name: "a blank profile secret inherits the global vault", selector: "eu", args: []string{"--client-secret", ""},
			existing: "falcon:\n  gcp_project_id: proj\n  credential_store: vault\neu:\n  cloud: eu-1\n  credential_store: vault\n  azure_vault_name: kv\n",
			want:     "falcon:\n  gcp_project_id: proj\n  credential_store: vault\neu:\n  cloud: eu-1\n",
		},
		{
			name: "the vault store needs a vault", args: []string{"--credential-store", "vault"},
			existing: "falcon:\n  client_id: id\n",
			wantErr:  "--credential-store vault needs a vault",
		},
		{
			name: "vault flags for two providers", args: []string{"--credential-store", "vault", "--aws-secret-name", "s", "--gcp-project-id", "p"},
			wantErr: "vault flags for more than one provider (aws, gcp)",
		},
		{
			name: "an incomplete vault", args: []string{"--credential-store", "vault", "--oci-vault-name", "v"},
			wantErr: "oci vault: set oci_compartment_id",
		},
		{
			name: "a vault flag alone doesn't pick the vault store", args: []string{"--aws-secret-name", "s"},
			existing: "falcon:\n  client_id: id\n",
			wantErr:  "--aws-secret-name needs --credential-store vault",
		},
		{
			name: "a vault flag with another store", args: []string{"--gcp-project-id", "p", "--credential-store", "keychain"},
			wantErr: "--gcp-project-id needs --credential-store vault",
		},
		{
			name: "no secret with the vault store", args: []string{"--client-secret", testSecret, "--credential-store", "vault", "--gcp-project-id", "p"},
			wantErr: "--client-secret can't be saved with the vault store",
		},
		{
			name: "nothing to move off a vault", args: []string{"--credential-store", "keychain"},
			existing: "falcon:\n  credential_store: vault\n  gcp_project_id: proj\n",
			wantErr:  `section "falcon" reads its secret from a vault`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyring.MockInit()
			for account, secret := range tt.stored {
				if err := keyring.Set(keychain.Service, account, secret); err != nil {
					t.Fatal(err)
				}
			}
			if tt.mockErr != nil {
				keyring.MockInitWithError(tt.mockErr)
			}

			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			viper.Reset()
			config.ConfigFile = ""
			t.Cleanup(func() { viper.Reset(); config.ConfigFile = "" })
			path := filepath.Join(home, ".falcon", "config.yaml")
			if tt.existing != "" {
				writeConfig(t, path, tt.existing)
				config.ConfigFile = path
			}

			var errOut bytes.Buffer
			opts := &Options{
				IO:       &iostreams.IOStreams{In: io.NopCloser(strings.NewReader("")), Out: io.Discard, ErrOut: &errOut},
				Selector: tt.selector,
			}
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			for _, f := range fields {
				flags.String(f.flag, "", "")
			}
			for _, key := range config.VaultLocatorKeys {
				flags.String(flagName(key), "", "")
			}
			flags.StringVar(&opts.ConfigFormat, "config-format", "yaml", "")
			// The same default as the real flag, so the cases without
			// --credential-store show that the default doesn't override a
			// section's store.
			flags.StringVar(&opts.CredentialStore, "credential-store", config.CredentialStoreFile, "")
			if err := flags.Parse(tt.args); err != nil {
				t.Fatal(err)
			}

			err := configRun(flags, opts)
			if strings.Contains(errOut.String(), testSecret) || (err != nil && strings.Contains(err.Error(), testSecret)) {
				t.Error("the client secret was printed")
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("configRun() error = %v, want it to contain %q", err, tt.wantErr)
				}
				if got := readConfig(t, path); got != tt.existing {
					t.Errorf("config.yaml changed to %q after an error, want %q", got, tt.existing)
				}
				return
			}
			if err != nil {
				t.Fatalf("configRun() error = %v", err)
			}
			if got := readConfig(t, path); got != tt.want {
				t.Errorf("config.yaml =\n%s\nwant\n%s", got, tt.want)
			}
			if tt.wantKeys == nil {
				return
			}
			if tt.mockErr != nil {
				t.Fatal("wantKeys with mockErr: the mock store can't be read")
			}
			for _, account := range []string{"falcon", "eu"} {
				got, err := keyring.Get(keychain.Service, account)
				want, ok := tt.wantKeys[account]
				switch {
				case !ok && !errors.Is(err, keyring.ErrNotFound):
					t.Errorf("keychain %q = %q, %v; want no entry", account, got, err)
				case ok && got != want:
					t.Errorf("keychain %q = %q, %v; want %q", account, got, err, want)
				}
			}
		})
	}
}
