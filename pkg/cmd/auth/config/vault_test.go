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
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/AlecAivazis/survey/v2"
)

// scriptedPrompts replaces surveyAskOne with one that records each prompt's
// message and answers it from answers, keyed by message. A message missing
// from answers takes the prompt's default. Tests that use it don't run in
// parallel.
func scriptedPrompts(t *testing.T, answers map[string]string) *[]string {
	t.Helper()
	var asked []string
	prev := surveyAskOne
	surveyAskOne = func(p survey.Prompt, response any, _ ...survey.AskOpt) error {
		var msg, def string
		switch q := p.(type) {
		case *survey.Select:
			msg = q.Message
			def = fmt.Sprint(q.Default)
		case *survey.Input:
			msg, def = q.Message, q.Default
		default:
			t.Fatalf("unexpected prompt %T", p)
		}
		asked = append(asked, msg)
		answer, ok := answers[msg]
		if !ok {
			answer = def
		}
		s, ok := response.(*string)
		if !ok {
			t.Fatalf("response is %T, want *string", response)
		}
		*s = answer
		return nil
	}
	t.Cleanup(func() { surveyAskOne = prev })
	return &asked
}

func TestAskVaultProvider(t *testing.T) {
	const awsFile = "falcon:\n  credential_store: vault\n  aws_secret_name: falcon\n  aws_secret_region: us-east-1\n"
	const pickProvider = "Cloud vault that holds the settings:"

	tests := []struct {
		name      string
		file      string
		locators  map[string]string // vault flags
		answers   map[string]string
		want      map[string]string // locators after askVault
		wantAsked []string
	}{
		{
			// The review's case: Azure sorts after AWS in vault.Providers, so
			// picking the first of the merged set chose AWS.
			name:     "a flag for another provider picks it",
			file:     awsFile,
			locators: map[string]string{"azure_vault_name": "kv"},
			want:     map[string]string{"azure_vault_name": "kv", "azure_managed_identity_client_id": ""},
			wantAsked: []string{
				"Client ID of a user-assigned managed identity (blank for the default credential):",
			},
		},
		{
			name:     "a flag for the file's provider asks only what's missing",
			file:     awsFile,
			locators: map[string]string{"aws_secret_name": "other"},
			want:     map[string]string{"aws_secret_name": "other", "aws_secret_region": "us-east-1"},
			wantAsked: []string{
				"AWS region of the secret (blank for the AWS default):",
			},
		},
		{
			name: "no flag offers the file's provider",
			file: "falcon:\n  credential_store: vault\n  gcp_project_id: proj\n",
			want: map[string]string{"gcp_project_id": "proj"},
			wantAsked: []string{
				pickProvider,
				"GCP project ID:",
			},
		},
		{
			name:    "no flag and no file asks for the provider",
			answers: map[string]string{pickProvider: "oci", "OCI Vault name:": "v", "OCID of the vault's compartment:": "c"},
			want:    map[string]string{"oci_vault_name": "v", "oci_compartment_id": "c"},
			wantAsked: []string{
				pickProvider,
				"OCI Vault name:",
				"OCID of the vault's compartment:",
			},
		},
		{
			name:      "flags for two providers ask nothing",
			locators:  map[string]string{"aws_secret_name": "s", "gcp_project_id": "p"},
			want:      map[string]string{"aws_secret_name": "s", "gcp_project_id": "p"},
			wantAsked: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if tt.file != "" {
				writeConfig(t, path, tt.file)
			}
			asked := scriptedPrompts(t, tt.answers)
			locators := maps.Clone(tt.locators)
			if locators == nil {
				locators = map[string]string{}
			}

			if err := askVault(path, "falcon", locators); err != nil {
				t.Fatalf("askVault() error = %v", err)
			}
			if !maps.Equal(locators, tt.want) {
				t.Errorf("locators = %v, want %v", locators, tt.want)
			}
			if !slices.Equal(*asked, tt.wantAsked) {
				t.Errorf("asked %q, want %q", *asked, tt.wantAsked)
			}

			// What the prompt gathered must save as one vault.
			if len(tt.want) > 0 && len(tt.wantAsked) > 0 {
				settings, err := applyVault(path, "falcon", []setting{{"credential_store", "vault"}}, locators)
				if err != nil {
					t.Fatalf("applyVault() after askVault: %v", err)
				}
				for _, s := range settings {
					if v, ok := tt.want[s.key]; ok && s.value != v {
						t.Errorf("applyVault saves %s = %q, want %q", s.key, s.value, v)
					}
				}
			}
		})
	}
}
