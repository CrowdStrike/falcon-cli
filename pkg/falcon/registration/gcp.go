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

// ListGCPAccounts returns up to limit registered GCP projects. It returns a
// nil slice when the API sends no accounts payload, such as on a multi-status
// response.
func ListGCPAccounts(ctx context.Context, c *client.CrowdStrikeAPISpecification, limit int64) ([]*models.DomainGCPAccountV1, error) {
	params := cspm_registration.NewGetCSPMGCPAccountParams().WithContext(ctx)
	params.Limit = &limit

	// Migrating to CloudRegistrationGcpGetEntities changes the shape of the
	// returned accounts; deferred to a separate change.
	resp, _, err := c.CspmRegistration.GetCSPMGCPAccount(params) //nolint:staticcheck // SA1019: migration deferred
	if err != nil {
		return nil, falcon.HandleAPIError(err, "list GCP registrations")
	}
	if resp == nil || resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// GCPCreateParams describes the GCP registration CreateGCPRegistration
// creates.
type GCPCreateParams struct {
	// EntityID is the GCP project number or organization ID.
	EntityID string
	// InfraProjectID is the infrastructure project ID.
	InfraProjectID string
	// DeploymentMethod is the deployment method, such as service_account or
	// workload_identity.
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
		return nil, falcon.HandleAPIError(err, "create GCP registration")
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
		return falcon.HandleAPIError(err, "delete GCP registration")
	}
	return nil
}
