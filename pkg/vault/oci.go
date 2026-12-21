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
	"encoding/base64"
	"fmt"
	"net/http"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/common/auth"
	"github.com/oracle/oci-go-sdk/v65/keymanagement"
	"github.com/oracle/oci-go-sdk/v65/secrets"
	ocivault "github.com/oracle/oci-go-sdk/v65/vault"
)

// ociSource reads the falcon-* and falcon_* secrets of an OCI Vault, found by
// its display name in a compartment. It authenticates with the OCI config
// file when it has a usable DEFAULT profile, and otherwise as the instance
// principal of the compute instance it runs on. The SDK reads
// ~/.oci/config, or OCI_CONFIG_FILE when ~/.oci/config doesn't exist.
func ociSource(l Locator) source {
	describe := fmt.Sprintf("OCI Vault %q", l.OCIVaultName)
	return source{
		describe: describe,
		fetch: func(ctx context.Context, want []string) (map[string]string, error) {
			provider, err := ociProvider(ctx)
			if err != nil {
				return nil, err
			}
			vaultID, err := ociVaultID(ctx, provider, l.OCICompartmentID, l.OCIVaultName, describe)
			if err != nil {
				return nil, err
			}

			vaults, err := ocivault.NewVaultsClientWithConfigurationProvider(provider)
			if err != nil {
				return nil, fmt.Errorf("creating the OCI Vault client: %w", err)
			}
			ids := map[string]string{}
			var names []string
			req := ocivault.ListSecretsRequest{
				CompartmentId:  common.String(l.OCICompartmentID),
				VaultId:        common.String(vaultID),
				LifecycleState: ocivault.SecretSummaryLifecycleStateActive,
				Limit:          common.Int(100),
			}
			for {
				resp, err := vaults.ListSecrets(ctx, req)
				if err != nil {
					return nil, ociError(err, describe, "SECRET_INSPECT")
				}
				for _, s := range resp.Items {
					if s.SecretName == nil || s.Id == nil {
						continue
					}
					names = append(names, *s.SecretName)
					ids[*s.SecretName] = *s.Id
				}
				if resp.OpcNextPage == nil {
					break
				}
				req.Page = resp.OpcNextPage
			}

			bundles, err := secrets.NewSecretsClientWithConfigurationProvider(provider)
			if err != nil {
				return nil, fmt.Errorf("creating the OCI Secrets client: %w", err)
			}
			return collect(ctx, names, want, func(ctx context.Context, name string) (string, error) {
				what := fmt.Sprintf("secret %q in %s", name, describe)
				resp, err := bundles.GetSecretBundle(ctx, secrets.GetSecretBundleRequest{SecretId: common.String(ids[name])})
				if err != nil {
					return "", ociError(err, what, "SECRET_BUNDLE_READ")
				}
				content, ok := resp.SecretBundleContent.(secrets.Base64SecretBundleContentDetails)
				if !ok || content.Content == nil {
					return "", fmt.Errorf("%s has no base64 content", what)
				}
				data, err := base64.StdEncoding.DecodeString(*content.Content)
				if err != nil {
					return "", fmt.Errorf("decoding %s: %w", what, err)
				}
				return string(data), nil
			})
		},
	}
}

// ociProvider returns the OCI config file's provider when it has a usable
// key, else the instance principal provider.
func ociProvider(ctx context.Context) (common.ConfigurationProvider, error) {
	if p := common.DefaultConfigProvider(); p != nil {
		if ok, err := common.IsConfigurationProviderValid(p); ok && err == nil {
			return p, nil
		}
	}
	p, err := withContext(ctx, instancePrincipal)
	if err != nil {
		return nil, fmt.Errorf("no OCI credentials: no usable ~/.oci/config profile (or OCI_CONFIG_FILE), and not running as an instance principal: %w", err)
	}
	return p, nil
}

// instancePrincipal is the instance principal lookup. Tests replace it.
var instancePrincipal = auth.InstancePrincipalConfigurationProvider

// withContext runs fn, and returns ctx's error if ctx ends first. The
// instance principal lookup takes no context and retries the metadata
// endpoint on its own, so outside OCI it could otherwise run well past the
// vault timeout and ignore Ctrl-C. fn keeps running in the background after
// ctx ends; the CLI exits soon after.
func withContext[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := fn()
		done <- result{v, err}
	}()
	select {
	case r := <-done:
		return r.v, r.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// ociVaultID returns the OCID of the active vault named name in compartment.
func ociVaultID(ctx context.Context, provider common.ConfigurationProvider, compartment, name, describe string) (string, error) {
	kms, err := keymanagement.NewKmsVaultClientWithConfigurationProvider(provider)
	if err != nil {
		return "", fmt.Errorf("creating the OCI KMS client: %w", err)
	}
	req := keymanagement.ListVaultsRequest{
		CompartmentId: common.String(compartment),
		Limit:         common.Int(100),
	}
	for {
		resp, err := kms.ListVaults(ctx, req)
		if err != nil {
			return "", ociError(err, fmt.Sprintf("the vaults of compartment %q", compartment), "VAULT_INSPECT")
		}
		for _, v := range resp.Items {
			if v.DisplayName != nil && *v.DisplayName == name && v.Id != nil &&
				v.LifecycleState == keymanagement.VaultSummaryLifecycleStateActive {
				return *v.Id, nil
			}
		}
		if resp.OpcNextPage == nil {
			return "", fmt.Errorf("%s not found among the active vaults of compartment %q", describe, compartment)
		}
		req.Page = resp.OpcNextPage
	}
}

// ociError turns the common OCI errors into short messages. perm is the IAM
// permission the request needs. The SDK's own message is a dozen lines of
// troubleshooting text, so a service error keeps only its status, code,
// message and request ID.
func ociError(err error, describe, perm string) error {
	se, ok := common.IsServiceError(err)
	if !ok {
		return fmt.Errorf("reading %s: %w", describe, err)
	}
	short := fmt.Errorf("%d %s: %s (opc-request-id %s)",
		se.GetHTTPStatusCode(), se.GetCode(), se.GetMessage(), se.GetOpcRequestID())
	switch se.GetHTTPStatusCode() {
	case http.StatusUnauthorized:
		return fmt.Errorf("authenticating to OCI for %s failed: %w", describe, short)
	case http.StatusNotFound, http.StatusForbidden:
		// OCI answers 404 for a resource the caller may not see.
		return fmt.Errorf("%s not found, or access denied: the identity needs %s: %w", describe, perm, short)
	default:
		return fmt.Errorf("reading %s: %w", describe, short)
	}
}
