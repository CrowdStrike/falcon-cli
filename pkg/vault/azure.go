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

package vault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// azureSource reads the falcon-* secrets of an Azure Key Vault. Credentials
// come from DefaultAzureCredential (env vars, workload or managed identity,
// or the Azure CLI), or from the user-assigned managed identity that
// azure_managed_identity_client_id names.
func azureSource(l Locator) source {
	url := azureVaultURL(l.AzureVaultName)
	describe := fmt.Sprintf("Azure Key Vault %q", l.AzureVaultName)
	return source{
		describe: describe,
		fetch: func(ctx context.Context, want []string) (map[string]string, error) {
			var cred azcore.TokenCredential
			var err error
			if id := l.AzureManagedIdentityClientID; id != "" {
				cred, err = azidentity.NewManagedIdentityCredential(&azidentity.ManagedIdentityCredentialOptions{
					ID: azidentity.ClientID(id),
				})
			} else {
				cred, err = azidentity.NewDefaultAzureCredential(nil)
			}
			if err != nil {
				return nil, fmt.Errorf("creating the Azure credential: %w", err)
			}
			client, err := azsecrets.NewClient(url, cred, nil)
			if err != nil {
				return nil, fmt.Errorf("creating the client for %s: %w", describe, err)
			}

			// Listing returns names only. Only the falcon-* secrets are read.
			var names []string
			pager := client.NewListSecretPropertiesPager(nil)
			for pager.More() {
				page, err := pager.NextPage(ctx)
				if err != nil {
					return nil, azureError(err, describe, "secrets/list")
				}
				for _, p := range page.Value {
					if p.ID == nil || (p.Attributes != nil && p.Attributes.Enabled != nil && !*p.Attributes.Enabled) {
						continue
					}
					names = append(names, p.ID.Name())
				}
			}
			return collect(ctx, names, want, func(ctx context.Context, name string) (string, error) {
				resp, err := client.GetSecret(ctx, name, "", nil)
				if err != nil {
					return "", azureError(err, fmt.Sprintf("secret %q in %s", name, describe), "secrets/get")
				}
				if resp.Value == nil {
					return "", fmt.Errorf("secret %q in %s has no value", name, describe)
				}
				return *resp.Value, nil
			})
		},
	}
}

// azureVaultURL returns the URL of the Key Vault name, which may already be
// a URL.
func azureVaultURL(name string) string {
	if strings.HasPrefix(strings.ToLower(name), "https://") {
		return name
	}
	return fmt.Sprintf("https://%s.vault.azure.net/", name)
}

// azureError turns the common Key Vault errors into short messages. perm is
// the data action the request needs.
func azureError(err error, describe, perm string) error {
	var respErr *azcore.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.StatusCode {
		case http.StatusUnauthorized:
			return fmt.Errorf("authenticating to %s failed: %w", describe, err)
		case http.StatusForbidden:
			return fmt.Errorf("access to %s denied: the identity needs the Key Vault Secrets User role, or %s: %w", describe, perm, err)
		case http.StatusNotFound:
			return fmt.Errorf("%s not found: %w", describe, err)
		}
	}
	return fmt.Errorf("reading %s: %w", describe, err)
}
