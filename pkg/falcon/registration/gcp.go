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
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_google_cloud_registration"
	"github.com/crowdstrike/gofalcon/falcon/client/cspm_registration"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// MaxGCPPage is the largest page the GCP account endpoint returns. Live, it
// lowers a larger limit to this without an error.
const MaxGCPPage = int64(500)

// GCPDeploymentMethods are the deployment_method values of a GCP
// registration, as the docs list them. infrastructure-manager also needs
// infra_manager_region, which the CLI doesn't send yet.
var GCPDeploymentMethods = []string{"terraform-native", "infrastructure-manager", "cspm-legacy"}

// ListGCPAccounts returns the registered GCP accounts (projects and
// organizations) selected by p, in API order, and the number of accounts.
// onPage, when not nil, is called after every page with the accounts fetched
// so far and the total; an error from it stops the walk and ListGCPAccounts
// returns it unchanged. On success the result is never nil.
//
// It reads the legacy GetCSPMGCPAccount endpoint, which the spec marks
// deprecated. The newer cloud-registration-gcp-get-entities endpoint does
// not list the legacy registrations: a live check found 23 of 26 and 2 of 2
// of these accounts missing from it. Move to it when legacy GCP registrations
// are no longer supported. The endpoint has no known depth window: live, it
// accepts any offset.
func ListGCPAccounts(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) ([]*models.DomainGCPAccountV1, int64, error) {
	return walkRecords(ctx, p, MaxGCPPage, onPage, func(ctx context.Context, offset, limit int64) ([]*models.DomainGCPAccountV1, int64, error) {
		params := cspm_registration.NewGetCSPMGCPAccountParams().WithContext(ctx)
		params.Limit = &limit
		params.Offset = &offset
		resp, _, err := c.CspmRegistration.GetCSPMGCPAccount(params) //nolint:staticcheck // SA1019: the replacement lacks legacy registrations (see above)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "GetCSPMGCPAccount")
		}
		if resp == nil || resp.Payload == nil {
			return nil, 0, nil
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}

// GCPCreateParams describes the GCP registration CreateGCPRegistration
// creates.
type GCPCreateParams struct {
	// EntityID is the GCP project number or organization ID.
	EntityID string
	// InfraProjectID is the infrastructure project ID.
	InfraProjectID string
	// DeploymentMethod is the deployment method, one of GCPDeploymentMethods.
	DeploymentMethod string
}

// CreateGCPRegistration registers a GCP project or organization and returns
// the registrations the API reports as created.
func CreateGCPRegistration(ctx context.Context, c *client.CrowdStrikeAPISpecification, p GCPCreateParams) ([]*models.DtoGCPRegistration, error) {
	params := cloud_google_cloud_registration.NewCloudRegistrationGcpCreateRegistrationParams().WithContext(ctx)
	params.Body = &models.DtoGCPRegistrationCreateRequestExtV1{
		Resources: []*models.DtoCreateGCPRegistrationRequest{
			{
				EntityID:         []string{p.EntityID},
				InfraProjectID:   &p.InfraProjectID,
				DeploymentMethod: &p.DeploymentMethod,
			},
		},
	}
	resp, err := c.CloudGoogleCloudRegistration.CloudRegistrationGcpCreateRegistration(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "CloudRegistrationGcpCreateRegistration")
	}
	if resp == nil || resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// DeleteGCPRegistrations deletes the GCP registrations with the given IDs.
func DeleteGCPRegistrations(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) error {
	// The GCP delete API takes a single comma-separated string of IDs.
	params := cloud_google_cloud_registration.NewCloudRegistrationGcpDeleteRegistrationParams().WithContext(ctx)
	params.Ids = strings.Join(ids, ",")
	if _, err := c.CloudGoogleCloudRegistration.CloudRegistrationGcpDeleteRegistration(params); err != nil {
		return falcon.HandleAPIError(err, "CloudRegistrationGcpDeleteRegistration")
	}
	return nil
}
