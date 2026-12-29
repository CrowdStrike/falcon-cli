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

// Package vault reads Falcon CLI settings, such as the API client ID and
// secret, from a cloud secret store: AWS Secrets Manager, Azure Key Vault,
// GCP Secret Manager or OCI Vault.
//
// A Locator names the store. AWS keeps every setting in one secret whose
// value is a JSON object, such as {"client_id": "...", "client_secret": "..."}.
// Azure, GCP and OCI keep one secret per setting, named with a falcon prefix,
// such as falcon-client-id or FALCON_CLIENT_SECRET. Only those secrets are
// read, so other secrets in the same vault or project are never touched.
//
// Names match as falcon-cli's settings do: in any case, with dashes for
// underscores and an optional falcon prefix, so FALCON-CLIENT-ID,
// falcon_client_id and client-id all name client_id.
package vault

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

// The settings that locate a vault. They are read from the active section of
// the config file, or from the matching flags and FALCON_* env vars.
//
//nolint:gosec // setting names, not credentials
const (
	KeyAWSSecretName                = "aws_secret_name"
	KeyAWSSecretRegion              = "aws_secret_region"
	KeyAzureVaultName               = "azure_vault_name"
	KeyAzureManagedIdentityClientID = "azure_managed_identity_client_id"
	KeyGCPProjectID                 = "gcp_project_id"
	KeyOCIVaultName                 = "oci_vault_name"
	KeyOCICompartmentID             = "oci_compartment_id"
)

// The vault providers.
const (
	ProviderAWS   = "aws"
	ProviderAzure = "azure"
	ProviderGCP   = "gcp"
	ProviderOCI   = "oci"
)

// Providers are the vault providers, in the order auth config offers them.
var Providers = []string{ProviderAWS, ProviderAzure, ProviderGCP, ProviderOCI}

// ProviderKeys are the locator settings of each provider.
var ProviderKeys = map[string][]string{
	ProviderAWS:   {KeyAWSSecretName, KeyAWSSecretRegion},
	ProviderAzure: {KeyAzureVaultName, KeyAzureManagedIdentityClientID},
	ProviderGCP:   {KeyGCPProjectID},
	ProviderOCI:   {KeyOCIVaultName, KeyOCICompartmentID},
}

// Timeout is how long Fetch waits for a vault, including the cloud SDK's
// credential lookup, which can wait on an instance metadata endpoint.
var Timeout = 60 * time.Second

// ErrNoVault means a Locator names no vault.
var ErrNoVault = errors.New("no vault is set: set aws_secret_name, azure_vault_name, gcp_project_id, or oci_vault_name and oci_compartment_id")

// Locator names the vault to read. Exactly one provider's settings must be
// set; see Provider.
type Locator struct {
	// AWSSecretName is the name or ARN of an AWS Secrets Manager secret
	// whose value is a JSON object of settings.
	AWSSecretName string
	// AWSSecretRegion is the secret's AWS region. When empty, the AWS SDK
	// picks it (AWS_REGION, or the region of the AWS profile).
	AWSSecretRegion string
	// AzureVaultName is an Azure Key Vault name, or its full https URL.
	AzureVaultName string
	// AzureManagedIdentityClientID selects a user-assigned managed identity.
	// When empty, DefaultAzureCredential is used.
	AzureManagedIdentityClientID string
	// GCPProjectID is the GCP project whose Secret Manager holds the secrets.
	GCPProjectID string
	// OCIVaultName is the display name of an OCI Vault.
	OCIVaultName string
	// OCICompartmentID is the OCID of the compartment that holds the vault.
	OCICompartmentID string
}

// Get returns the locator setting key, such as aws_secret_name.
func (l Locator) Get(key string) string {
	switch key {
	case KeyAWSSecretName:
		return l.AWSSecretName
	case KeyAWSSecretRegion:
		return l.AWSSecretRegion
	case KeyAzureVaultName:
		return l.AzureVaultName
	case KeyAzureManagedIdentityClientID:
		return l.AzureManagedIdentityClientID
	case KeyGCPProjectID:
		return l.GCPProjectID
	case KeyOCIVaultName:
		return l.OCIVaultName
	case KeyOCICompartmentID:
		return l.OCICompartmentID
	}
	return ""
}

// NewLocator builds a Locator from get, which returns a locator setting by
// key.
func NewLocator(get func(key string) string) Locator {
	return Locator{
		AWSSecretName:                strings.TrimSpace(get(KeyAWSSecretName)),
		AWSSecretRegion:              strings.TrimSpace(get(KeyAWSSecretRegion)),
		AzureVaultName:               strings.TrimSpace(get(KeyAzureVaultName)),
		AzureManagedIdentityClientID: strings.TrimSpace(get(KeyAzureManagedIdentityClientID)),
		GCPProjectID:                 strings.TrimSpace(get(KeyGCPProjectID)),
		OCIVaultName:                 strings.TrimSpace(get(KeyOCIVaultName)),
		OCICompartmentID:             strings.TrimSpace(get(KeyOCICompartmentID)),
	}
}

// Set returns the providers for which the Locator sets any setting, in the
// order of Providers.
func (l Locator) Set() []string {
	var set []string
	for _, p := range Providers {
		for _, key := range ProviderKeys[p] {
			if l.Get(key) != "" {
				set = append(set, p)
				break
			}
		}
	}
	return set
}

// Provider returns the provider the Locator names. It returns ErrNoVault when
// no provider's settings are set, and an error when more than one provider's
// are, or a provider is missing a required setting.
func (l Locator) Provider() (string, error) {
	set := l.Set()
	switch len(set) {
	case 0:
		return "", ErrNoVault
	case 1:
	default:
		return "", fmt.Errorf("settings for more than one vault are set (%s): keep one", strings.Join(set, ", "))
	}

	var missing []string
	switch p := set[0]; p {
	case ProviderAWS:
		if l.AWSSecretName == "" {
			missing = append(missing, KeyAWSSecretName)
		}
	case ProviderAzure:
		if l.AzureVaultName == "" {
			missing = append(missing, KeyAzureVaultName)
		}
	case ProviderOCI:
		if l.OCIVaultName == "" {
			missing = append(missing, KeyOCIVaultName)
		}
		if l.OCICompartmentID == "" {
			missing = append(missing, KeyOCICompartmentID)
		}
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("%s vault: set %s", set[0], strings.Join(missing, " and "))
	}
	return set[0], nil
}

// source reads settings from one provider. describe names the vault in
// messages, and fetch returns the settings named in want.
type source struct {
	describe string
	fetch    func(ctx context.Context, want []string) (map[string]string, error)
}

// newSource returns the source for provider. Tests replace it.
var newSource = func(provider string, l Locator) source {
	switch provider {
	case ProviderAWS:
		return awsSource(l)
	case ProviderAzure:
		return azureSource(l)
	case ProviderGCP:
		return gcpSource(l)
	default:
		return ociSource(l)
	}
}

// Fetch reads the settings named in want, such as client_id and
// client_secret, from the vault l names. The keys of the map it returns are
// in want, and a setting the vault doesn't hold is left out. It returns an
// error when the vault holds none of them, so a wrong vault name or empty
// secret can't look like missing credentials.
func Fetch(ctx context.Context, l Locator, want []string) (map[string]string, error) {
	provider, err := l.Provider()
	if err != nil {
		return nil, err
	}
	src := newSource(provider, l)

	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	values, err := src.fetch(ctx, want)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%s did not answer within %s: %w", src.describe, Timeout, err)
		}
		return nil, err
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("%s holds no Falcon settings: %s", src.describe, namingHint(provider))
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	slog.Debug("read settings from a vault", "vault", src.describe, "settings", keys)
	return values, nil
}

// namingHint says how provider's secrets must be named.
func namingHint(provider string) string {
	if provider == ProviderAWS {
		return `its value must be a JSON object such as {"client_id": "...", "client_secret": "..."}`
	}
	return "name its secrets falcon-client-id, falcon-client-secret and so on"
}

// Normalize returns the setting a secret or JSON key names: name in lower
// case, with dashes as underscores and without a falcon_ prefix.
func Normalize(name string) string {
	n := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
	return strings.TrimPrefix(n, "falcon_")
}

// hasFalconPrefix reports whether a secret name starts with falcon- or
// falcon_, in any case.
func hasFalconPrefix(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "falcon-") || strings.HasPrefix(n, "falcon_")
}

// pick returns, from names, the names of the settings in want, keyed by the
// setting. With requirePrefix, names without a falcon prefix are skipped. Two
// names for the same setting are an error, since either could win.
func pick(names []string, want []string, requirePrefix bool) (map[string]string, error) {
	picked := map[string]string{}
	for _, name := range names {
		if requirePrefix && !hasFalconPrefix(name) {
			continue
		}
		key := Normalize(name)
		if !slices.Contains(want, key) {
			continue
		}
		if prev, ok := picked[key]; ok {
			return nil, fmt.Errorf("both %q and %q name the setting %s: keep one", prev, name, key)
		}
		picked[key] = name
	}
	return picked, nil
}

// collect reads, through get, the secret of each name that names a setting
// in want. It suits the providers that keep one secret per setting. The
// reads are independent, so they run concurrently; the first error stops the
// rest. A blank secret is an error that names it, since it would otherwise
// override a good value in the config file.
func collect(ctx context.Context, names []string, want []string, get func(context.Context, string) (string, error)) (map[string]string, error) {
	picked, err := pick(names, want, true)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	values := make(map[string]string, len(picked))
	g, gctx := errgroup.WithContext(ctx)
	for key, name := range picked {
		g.Go(func() error {
			v, err := get(gctx, name)
			if err != nil {
				return err
			}
			v = strings.TrimSpace(v)
			if v == "" {
				return fmt.Errorf("secret %q is empty: give it a value, or delete it", name)
			}
			mu.Lock()
			values[key] = v
			mu.Unlock()
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return values, nil
}
