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
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/AlecAivazis/survey/v2"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/vault"
)

// flagName returns the flag of a setting: aws_secret_name is
// --aws-secret-name.
func flagName(key string) string {
	return strings.ReplaceAll(key, "_", "-")
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// vaultPrompts are the prompts for each provider's vault settings.
var vaultPrompts = map[string][]struct {
	key, message string
	required     bool
}{
	vault.ProviderAWS: {
		{vault.KeyAWSSecretName, "AWS Secrets Manager secret name or ARN:", true},
		{vault.KeyAWSSecretRegion, "AWS region of the secret (blank for the AWS default):", false},
	},
	vault.ProviderAzure: {
		{vault.KeyAzureVaultName, "Azure Key Vault name:", true},
		{vault.KeyAzureManagedIdentityClientID, "Client ID of a user-assigned managed identity (blank for the default credential):", false},
	},
	vault.ProviderGCP: {
		{vault.KeyGCPProjectID, "GCP project ID:", true},
	},
	vault.ProviderOCI: {
		{vault.KeyOCIVaultName, "OCI Vault name:", true},
		{vault.KeyOCICompartmentID, "OCID of the vault's compartment:", true},
	},
}

// askVault asks for the vault provider and its settings, and records the
// answers in locators. A vault flag picks the provider, even when the file
// names another one; otherwise the file's provider is the default choice.
// Settings that flags gave aren't asked. The defaults are the flags, then
// the section's current settings.
func askVault(path, section string, locators map[string]string) error {
	current := vault.NewLocator(func(key string) string {
		if v, ok := locators[key]; ok {
			return v
		}
		return sectionValue(path, section, key)
	})
	fromFlags := vault.NewLocator(func(key string) string { return locators[key] }).Set()
	fromFile := vault.NewLocator(func(key string) string { return sectionValue(path, section, key) }).Set()

	var provider string
	switch {
	case len(fromFlags) > 1:
		// applyVault reports the conflict.
		return nil
	case len(fromFlags) == 1:
		provider = fromFlags[0]
	default:
		provider = vault.ProviderAWS
		if len(fromFile) > 0 {
			provider = fromFile[0]
		}
		if err := askOne(&survey.Select{
			Message: "Cloud vault that holds the settings:",
			Options: vault.Providers,
			Default: provider,
			Description: func(value string, _ int) string {
				return map[string]string{
					vault.ProviderAWS:   "AWS Secrets Manager",
					vault.ProviderAzure: "Azure Key Vault",
					vault.ProviderGCP:   "GCP Secret Manager",
					vault.ProviderOCI:   "OCI Vault",
				}[value]
			},
		}, &provider); err != nil {
			return err
		}
	}
	for _, p := range vaultPrompts[provider] {
		if _, ok := locators[p.key]; ok {
			continue
		}
		var answer string
		var askOpts []survey.AskOpt
		if p.required {
			askOpts = append(askOpts, survey.WithValidator(survey.Required))
		}
		if err := askOne(&survey.Input{Message: p.message, Default: current.Get(p.key)}, &answer, askOpts...); err != nil {
			return err
		}
		locators[p.key] = strings.TrimSpace(answer)
	}
	return nil
}

// applyVault adds the vault settings to settings, which applyCredentialStore
// returned. With the vault store, the given settings are saved, the other
// providers' settings are removed, and the result must name exactly one
// vault. With another store, or when a profile goes back to inheriting the
// global store, every vault setting is removed, so the CLI doesn't read a
// vault the section no longer uses.
func applyVault(path, section string, settings []setting, locators map[string]string) ([]setting, error) {
	store := currentStore(path, section)
	for _, s := range settings {
		if s.key == "credential_store" {
			store = s.value
		}
	}
	if store != config.CredentialStoreVault {
		for _, key := range config.VaultLocatorKeys {
			settings = append(settings, setting{key, ""})
		}
		return settings, nil
	}

	// A flag takes precedence over the file. When the flags name a provider,
	// the file's settings for any other provider are dropped, so switching
	// from AWS to Azure doesn't leave two vaults.
	merged := func(key string) string {
		if v, ok := locators[key]; ok {
			return v
		}
		return sectionValue(path, section, key)
	}
	loc := vault.NewLocator(merged)
	switch given := vault.NewLocator(func(key string) string { return locators[key] }).Set(); len(given) {
	case 0:
	case 1:
		keep := vault.ProviderKeys[given[0]]
		loc = vault.NewLocator(func(key string) string {
			if slices.Contains(keep, key) {
				return merged(key)
			}
			return ""
		})
	default:
		return nil, fmt.Errorf("vault flags for more than one provider (%s): pass one", strings.Join(given, ", "))
	}
	if _, err := loc.Provider(); err != nil {
		return nil, flagError(err)
	}
	for _, key := range config.VaultLocatorKeys {
		settings = append(settings, setting{key, loc.Get(key)})
	}
	return settings, nil
}

// flagError says which flags name a vault.
func flagError(err error) error {
	if errors.Is(err, vault.ErrNoVault) {
		return errors.New("--credential-store vault needs a vault: pass --aws-secret-name, --azure-vault-name, --gcp-project-id, or --oci-vault-name and --oci-compartment-id")
	}
	return fmt.Errorf("--credential-store vault: %w", err)
}
