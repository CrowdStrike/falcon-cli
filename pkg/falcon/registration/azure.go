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

// MaxAzurePage is the largest page the Azure account endpoint returns. Live,
// it lowers a larger limit to this without an error.
const MaxAzurePage = int64(500)

// ListAzureAccounts returns the registered Azure tenants selected by p, in API
// order, and the number of tenants. onPage, when not nil, is called after
// every page with the tenants fetched so far and the total; an error from it
// stops the walk and ListAzureAccounts returns it unchanged. On success the
// result is never nil.
//
// It reads the legacy GetCSPMAzureAccount endpoint. The spec marks it
// deprecated, but its replacement, cloud-registration-azure-get-registration,
// gets one registration by tenant_id or registration_id and cannot list
// them. The endpoint has no known depth window: live, it accepts any offset.
func ListAzureAccounts(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) ([]*models.RegistrationAzureAccountV1Ext, int64, error) {
	return walkRecords(ctx, p, MaxAzurePage, onPage, func(ctx context.Context, offset, limit int64) ([]*models.RegistrationAzureAccountV1Ext, int64, error) {
		params := cspm_registration.NewGetCSPMAzureAccountParams().WithContext(ctx)
		params.Limit = &limit
		params.Offset = &offset
		resp, _, err := c.CspmRegistration.GetCSPMAzureAccount(params) //nolint:staticcheck // SA1019: no list-all replacement (see above)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "GetCSPMAzureAccount")
		}
		if resp == nil || resp.Payload == nil {
			return nil, 0, nil
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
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
		return nil, falcon.HandleAPIError(err, "CloudRegistrationAzureCreateRegistration")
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
		return falcon.HandleAPIError(err, "CloudRegistrationAzureDeleteRegistration")
	}
	return nil
}
