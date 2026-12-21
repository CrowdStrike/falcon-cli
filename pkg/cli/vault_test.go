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

package cli

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/root"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/vault"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/zalando/go-keyring"
)

// fakeVault replaces fetchVault with one that returns values, or err, and
// records each Locator it was asked for. Tests that use it don't run in
// parallel.
func fakeVault(t *testing.T, values map[string]string, err error) *[]vault.Locator {
	t.Helper()
	var calls []vault.Locator
	prev := fetchVault
	fetchVault = func(_ context.Context, l vault.Locator, want []string) (map[string]string, error) {
		calls = append(calls, l)
		if _, perr := l.Provider(); perr != nil {
			return nil, perr
		}
		if err != nil {
			return nil, err
		}
		out := map[string]string{}
		for _, k := range want {
			if v, ok := values[k]; ok {
				out[k] = v
			}
		}
		return out, nil
	}
	t.Cleanup(func() { fetchVault = prev })
	return &calls
}

// runVaultHook runs args through the real pre-run hook, and returns the
// config and page size a leaf command then sees.
func runVaultHook(t *testing.T, args ...string) (resolved, error) {
	t.Helper()
	viper.Reset()
	config.ConfigFile = ""
	t.Cleanup(func() { viper.Reset(); config.ConfigFile = "" })

	f := factory.New("test")
	f.IOStreams.Out = io.Discard
	f.IOStreams.ErrOut = io.Discard
	rootCmd := root.NewCmdRoot(f, "test")
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.PersistentPreRunE = persistentPreRun(f)

	var got resolved
	rootCmd.AddCommand(&cobra.Command{Use: "leaf", RunE: func(*cobra.Command, []string) error {
		cfg, err := f.Config()
		if err != nil {
			return err
		}
		got = resolved{cfg.ClientID, cfg.ClientSecret, cfg.MemberCID, cfg.Cloud, config.PageSize()}
		return nil
	}})
	rootCmd.SetArgs(args)
	return got, rootCmd.Execute()
}

func TestPersistentPreRunVault(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	const awsFile = "falcon:\n  credential_store: vault\n  aws_secret_name: falcon\n  aws_secret_region: us-east-1\n" +
		"  client_id: file-id\n  cloud: us-1\n  page_size: 10\n"
	vaultValues := map[string]string{"client_id": "vault-id", "client_secret": "vault-secret", "cloud": "eu-1", "page_size": "75"}
	fromVault := resolved{"vault-id", "vault-secret", "", "eu-1", 75}
	with := func(f func(*resolved)) resolved { r := fromVault; f(&r); return r }

	tests := []struct {
		name      string
		file      string
		args      []string
		env       map[string]string
		values    map[string]string // what the vault holds; nil means vaultValues
		fetchErr  error
		want      resolved
		wantCalls int
		wantLoc   vault.Locator
		wantErr   string
	}{
		{
			name: "vault beats the file", file: awsFile, args: []string{"leaf"},
			want: fromVault, wantCalls: 1,
			wantLoc: vault.Locator{AWSSecretName: "falcon", AWSSecretRegion: "us-east-1"},
		},
		{
			name: "the file fills what the vault lacks", file: awsFile + "  member_cid: file-child\n", args: []string{"leaf"},
			values: map[string]string{"client_secret": "vault-secret"},
			want:   resolved{"file-id", "vault-secret", "file-child", "us-1", 10}, wantCalls: 1,
		},
		{
			name: "env beats the vault", file: awsFile, args: []string{"leaf"},
			env:  map[string]string{"FALCON_CLOUD": "us-2", "FALCON_CLIENT_SECRET": "env-secret", "FALCON_PAGE_SIZE": "5"},
			want: with(func(r *resolved) { r.cloud, r.clientSecret, r.pageSize = "us-2", "env-secret", 5 }), wantCalls: 1,
		},
		{
			name: "flag beats the vault", file: awsFile, args: []string{"leaf", "--client-id", "flag-id"},
			want: with(func(r *resolved) { r.clientID = "flag-id" }), wantCalls: 1,
		},
		{
			name: "vault flags without a file", args: []string{"leaf", "--gcp-project-id", "proj"},
			env:  map[string]string{"FALCON_CREDENTIAL_STORE": "vault"},
			want: fromVault, wantCalls: 1,
			wantLoc: vault.Locator{GCPProjectID: "proj"},
		},
		{
			name: "vault env vars without a file", args: []string{"leaf"},
			env:  map[string]string{"FALCON_CREDENTIAL_STORE": "vault", "FALCON_OCI_VAULT_NAME": "v", "FALCON_OCI_COMPARTMENT_ID": "ocid1.compartment"},
			want: fromVault, wantCalls: 1, wantLoc: vault.Locator{OCIVaultName: "v", OCICompartmentID: "ocid1.compartment"},
		},
		{
			name: "a vault setting alone doesn't read the vault", args: []string{"leaf", "--gcp-project-id", "proj"},
			wantErr: `a vault setting such as gcp_project_id is set, but credential_store is not set in section "falcon"`,
		},
		{
			name: "a vault setting in the file alone doesn't read the vault", file: "falcon:\n  aws_secret_name: s\n", args: []string{"leaf"},
			wantErr: "credential_store is not set",
		},
		{
			name: "a vault flag overrides the file's vault", file: awsFile, args: []string{"leaf", "--aws-secret-name", "other"},
			want: fromVault, wantCalls: 1, wantLoc: vault.Locator{AWSSecretName: "other", AWSSecretRegion: "us-east-1"},
		},
		{
			name: "profile inherits the global vault", file: awsFile + "eu:\n  member_cid: eu-child\n",
			args: []string{"leaf", "--profile", "eu"},
			want: with(func(r *resolved) { r.memberCID = "eu-child" }), wantCalls: 1,
			wantLoc: vault.Locator{AWSSecretName: "falcon", AWSSecretRegion: "us-east-1"},
		},
		{
			name: "profile with its own vault inherits no global vault setting",
			file: awsFile + "eu:\n  credential_store: vault\n  azure_vault_name: kv\n", args: []string{"leaf", "--profile", "eu"},
			want: fromVault, wantCalls: 1, wantLoc: vault.Locator{AzureVaultName: "kv"},
		},
		{
			name: "profile with a file secret skips the global vault",
			file: awsFile + "eu:\n  client_secret: eu-secret\n", args: []string{"leaf", "--profile", "eu"},
			want: resolved{"file-id", "eu-secret", "", "us-1", 10},
		},
		{
			name: "no vault settings", file: "falcon:\n  credential_store: vault\n", args: []string{"leaf"},
			wantErr: "no vault is set", wantCalls: 1,
		},
		{
			name: "vault errors stop the command", file: awsFile, args: []string{"leaf"},
			fetchErr: errors.New("access denied"), wantErr: `reading settings from the vault of section "falcon": access denied`, wantCalls: 1,
		},
		{
			name: "a vault setting with the keychain store", args: []string{"leaf", "--azure-vault-name", "kv"},
			file:    "falcon:\n  client_id: id\n  credential_store: keychain\n",
			wantErr: "a vault setting such as azure_vault_name is set, but credential_store is keychain",
		},
		{
			name: "the vault must hold credentials", file: awsFile, args: []string{"leaf"},
			values: map[string]string{"cloud": "eu-1"}, wantErr: "Authentication is required", wantCalls: 1,
		},
		{name: "version never reads the vault", file: awsFile, args: []string{"version"}, fetchErr: errors.New("unreachable")},
		{name: "help never reads the vault", file: awsFile, args: []string{"help"}, fetchErr: errors.New("unreachable")},
		{
			name: "auth config never reads the vault", file: awsFile, fetchErr: errors.New("unreachable"),
			args: []string{"auth", "config", "--cloud", "us-2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyring.MockInit()
			home := isolateEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			if tt.file != "" {
				writeFile(t, filepath.Join(home, ".falcon", "config.yaml"), tt.file)
			}
			values := tt.values
			if values == nil {
				values = vaultValues
			}
			calls := fakeVault(t, values, tt.fetchErr)

			got, err := runVaultHook(t, tt.args...)
			if len(*calls) != tt.wantCalls {
				t.Errorf("the vault was read %d times, want %d", len(*calls), tt.wantCalls)
			}
			if tt.wantLoc != (vault.Locator{}) && len(*calls) > 0 && (*calls)[0] != tt.wantLoc {
				t.Errorf("vault Locator = %+v, want %+v", (*calls)[0], tt.wantLoc)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Execute(%v) error = %v, want it to contain %q", tt.args, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Execute(%v) error = %v", tt.args, err)
			}
			if tt.args[0] == "leaf" && got != tt.want {
				t.Errorf("resolved %+v, want %+v", got, tt.want)
			}
		})
	}
}
