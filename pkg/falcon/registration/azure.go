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

package registration

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_azure_registration"
	"github.com/crowdstrike/gofalcon/falcon/client/cspm_registration"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// ListAzureAccounts returns up to limit registered Azure tenants. It returns a
// nil slice when the API sends no accounts payload, such as on a multi-status
// response.
func ListAzureAccounts(ctx context.Context, c *client.CrowdStrikeAPISpecification, limit int64) ([]*models.RegistrationAzureAccountV1Ext, error) {
	params := cspm_registration.NewGetCSPMAzureAccountParams().WithContext(ctx)
	params.Limit = &limit

	// The replacement (cloud-security-registration-azure GET) requires a
	// tenant or registration ID and cannot list all tenants.
	resp, _, err := c.CspmRegistration.GetCSPMAzureAccount(params) //nolint:staticcheck // SA1019: no list-all replacement yet
	if err != nil {
		return nil, falcon.HandleAPIError(err, "list Azure registrations")
	}
	if resp == nil || resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// CreateAzureRegistration registers the Azure tenant with the given ID and
// returns the registrations the API reports as created.
func CreateAzureRegistration(ctx context.Context, c *client.CrowdStrikeAPISpecification, tenantID string) ([]*models.AzureTenantRegistration, error) {
	params := cloud_azure_registration.NewCloudRegistrationAzureCreateRegistrationParams().WithContext(ctx)
	params.Body = &models.AzureAzureRegistrationCreateRequestExtV1{
		Resource: &models.AzureAzureRegistrationCreateInput{
			TenantID: &tenantID,
		},
	}
	resp, err := c.CloudAzureRegistration.CloudRegistrationAzureCreateRegistration(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "create Azure registration")
	}
	if resp == nil || resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// DeleteAzureRegistrations deletes the Azure tenant registrations with the
// given tenant IDs.
func DeleteAzureRegistrations(ctx context.Context, c *client.CrowdStrikeAPISpecification, tenantIDs []string) error {
	params := cloud_azure_registration.NewCloudRegistrationAzureDeleteRegistrationParams().WithContext(ctx)
	params.TenantIds = tenantIDs
	if _, err := c.CloudAzureRegistration.CloudRegistrationAzureDeleteRegistration(params); err != nil {
		return falcon.HandleAPIError(err, "delete Azure registration")
	}
	return nil
}
