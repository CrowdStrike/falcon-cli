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

// Package registration calls the Falcon Cloud Security cloud account
// registration APIs for AWS, Azure, GCP and OCI.
package registration

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_aws_registration"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// maxAWSQueryLimit is the largest page the AWS account queries endpoint
// returns.
const maxAWSQueryLimit = int64(500)

// AWSListParams selects the AWS accounts ListAWSAccounts returns.
type AWSListParams struct {
	// Limit is the page size. With All, 0 means the API maximum.
	Limit int64
	// Offset is the first result to fetch.
	Offset int64
	// All fetches every page from Offset onwards instead of a single one.
	All bool
}

// ListAWSAccounts returns the registered AWS accounts selected by p, in API
// order. It returns a nil slice when the query matches no account IDs.
func ListAWSAccounts(ctx context.Context, c *client.CrowdStrikeAPISpecification, p AWSListParams) ([]*models.DomainCloudAWSAccountV1, error) {
	req := falcon.PageRequest{Offset: p.Offset, Limit: p.Limit, MaxLimit: maxAWSQueryLimit, All: p.All}
	ids, err := falcon.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		q := cloud_aws_registration.NewCloudRegistrationAwsQueryAccountsParams().WithContext(ctx)
		q.Limit = &limit
		q.Offset = &offset
		resp, _, err := c.CloudAwsRegistration.CloudRegistrationAwsQueryAccounts(q)
		if err != nil || resp == nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "query AWS accounts")
	}
	if len(ids) == 0 {
		return nil, nil
	}

	resources, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.DomainCloudAWSAccountV1, error) {
		e := cloud_aws_registration.NewCloudRegistrationAwsGetAccountsParams().WithContext(ctx)
		e.Ids = batch
		resp, _, err := c.CloudAwsRegistration.CloudRegistrationAwsGetAccounts(e)
		if err != nil || resp == nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "get AWS accounts")
	}
	return resources, nil
}

// GetAWSAccounts returns the registered AWS accounts with the given account
// IDs in a single request. It returns a nil slice when the API sends no
// accounts payload, such as on a multi-status response.
func GetAWSAccounts(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.DomainCloudAWSAccountV1, error) {
	params := cloud_aws_registration.NewCloudRegistrationAwsGetAccountsParams().WithContext(ctx)
	params.Ids = ids
	resp, _, err := c.CloudAwsRegistration.CloudRegistrationAwsGetAccounts(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "get AWS accounts")
	}
	if resp == nil || resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// AWSCreateParams describes the AWS account CreateAWSAccount registers.
type AWSCreateParams struct {
	// AccountID is the AWS account ID.
	AccountID string
	// AccountType is the account type, such as single or organization.
	AccountType string
}

// CreateAWSAccount registers an AWS account and returns the accounts the API
// reports as registered.
func CreateAWSAccount(ctx context.Context, c *client.CrowdStrikeAPISpecification, p AWSCreateParams) ([]*models.DomainCloudAWSAccountV1, error) {
	params := cloud_aws_registration.NewCloudRegistrationAwsCreateAccountParams().WithContext(ctx)
	params.Body = &models.RestAWSAccountCreateRequestExtv1{
		Resources: []*models.RestCloudAWSAccountCreateExtV1{
			{
				AccountID:   p.AccountID,
				AccountType: p.AccountType,
			},
		},
	}
	resp, _, err := c.CloudAwsRegistration.CloudRegistrationAwsCreateAccount(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "create AWS account registration")
	}
	if resp == nil || resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// AWSUpdateParams describes the AWS account registration UpdateAWSAccount
// updates.
type AWSUpdateParams struct {
	// AccountID is the AWS account ID.
	AccountID string
}

// UpdateAWSAccount updates an AWS account registration and returns the
// accounts the API reports as updated.
func UpdateAWSAccount(ctx context.Context, c *client.CrowdStrikeAPISpecification, p AWSUpdateParams) ([]*models.DomainCloudAWSAccountV1, error) {
	params := cloud_aws_registration.NewCloudRegistrationAwsUpdateAccountParams().WithContext(ctx)
	params.Body = &models.RestAWSAccountPatchRequestExtV1{
		Resources: []*models.RestAWSAccountPatchExtV1{
			{
				AccountID: &p.AccountID,
			},
		},
	}
	resp, _, err := c.CloudAwsRegistration.CloudRegistrationAwsUpdateAccount(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "update AWS account registration")
	}
	if resp == nil || resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// DeleteAWSAccounts deletes the AWS account registrations with the given
// account IDs.
func DeleteAWSAccounts(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) error {
	params := cloud_aws_registration.NewCloudRegistrationAwsDeleteAccountParams().WithContext(ctx)
	params.Ids = ids
	if _, _, err := c.CloudAwsRegistration.CloudRegistrationAwsDeleteAccount(params); err != nil {
		return falcon.HandleAPIError(err, "delete AWS account registration")
	}
	return nil
}
