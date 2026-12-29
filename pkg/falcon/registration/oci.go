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
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_oci_registration"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// MaxOCIPage is the largest page the OCI accounts endpoint returns. The spec
// says 10,000, but live a limit above 1,000 is rejected with HTTP 400.
const MaxOCIPage = int64(1000)

// ListOCITenancies returns the registered OCI tenancies selected by p, in API
// order, and the number of tenancies. onPage, when not nil, is called after
// every page with the tenancies fetched so far and the total; an error from
// it stops the walk and ListOCITenancies returns it unchanged. On success the
// result is never nil, also when the API answers with no content, as it does
// when no tenancy is registered.
//
// The endpoint pages by offset; its next_token is not supported. It has no
// known depth window.
func ListOCITenancies(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) ([]*models.DomainOCITenancyV1, int64, error) {
	return walkRecords(ctx, p, MaxOCIPage, onPage, func(ctx context.Context, offset, limit int64) ([]*models.DomainOCITenancyV1, int64, error) {
		params := cloud_oci_registration.NewCloudSecurityRegistrationOciGetAccountParams().WithContext(ctx)
		params.Limit = &limit
		params.Offset = &offset
		resp, _, _, err := c.CloudOciRegistration.CloudSecurityRegistrationOciGetAccount(params)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "CloudSecurityRegistrationOciGetAccount")
		}
		if resp == nil || resp.Payload == nil {
			return nil, 0, nil
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}

// OCICreateParams describes the OCI tenancy CreateOCITenancy registers.
type OCICreateParams struct {
	// TenancyOCID is the OCI tenancy OCID.
	TenancyOCID string
	// HomeRegion is the OCI home region, such as us-ashburn-1.
	HomeRegion string
	// UserEmail is the email address that receives notifications.
	UserEmail string
}

// CreateOCITenancy registers an OCI tenancy with no products and returns the
// tenancies the API reports as registered.
func CreateOCITenancy(ctx context.Context, c *client.CrowdStrikeAPISpecification, p OCICreateParams) ([]*models.DomainOCICreateResponse, error) {
	params := cloud_oci_registration.NewCloudSecurityRegistrationOciCreateAccountParams().WithContext(ctx)
	params.Body = &models.DomainOCITenancyCreateRequestExtV1{
		Resources: []*models.DomainOCITenancyCreateExtV1{
			{
				TenancyOcid: &p.TenancyOCID,
				HomeRegion:  &p.HomeRegion,
				UserEmail:   &p.UserEmail,
				Products:    []*models.DomainCloudOCIProductFeature{},
			},
		},
	}
	resp, _, err := c.CloudOciRegistration.CloudSecurityRegistrationOciCreateAccount(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "CloudSecurityRegistrationOciCreateAccount")
	}
	if resp == nil || resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// DeleteOCITenancies deletes the OCI tenancy registrations with the given IDs.
func DeleteOCITenancies(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) error {
	params := cloud_oci_registration.NewCloudSecurityRegistrationOciDeleteAccountParams().WithContext(ctx)
	params.Ids = ids
	ok, multi, err := c.CloudOciRegistration.CloudSecurityRegistrationOciDeleteAccount(params)
	if multi != nil {
		return falcon.ItemsResult("CloudSecurityRegistrationOciDeleteAccount", ids, multi, err)
	}
	return falcon.ItemsResult("CloudSecurityRegistrationOciDeleteAccount", ids, ok, err)
}
