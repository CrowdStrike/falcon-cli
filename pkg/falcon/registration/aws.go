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

// MaxAWSPage is the largest page the AWS account queries endpoint returns.
// Live, it lowers a larger limit to this without an error.
const MaxAWSPage = int64(500)

// AWSListParams selects the AWS accounts ListAWSAccounts returns.
type AWSListParams struct {
	// Limit is the number of accounts to return. ListAWSAccounts fetches as
	// many pages of IDs as that takes. Values below 1 mean one full page. All
	// overrides it.
	Limit int64
	// All returns every account.
	All bool
}

// ListAWSAccounts returns the registered AWS accounts selected by p, in API
// order, and the number of accounts. It walks the account IDs, then fetches
// the accounts in batches. onPage, when not nil, is called after every page
// of IDs with the IDs fetched so far and the total; an error from it stops
// the walk and ListAWSAccounts returns it unchanged. On success the result is
// never nil.
//
// The endpoint has no known depth window: live, it accepts any offset.
func ListAWSAccounts(ctx context.Context, c *client.CrowdStrikeAPISpecification, p AWSListParams, onPage func(fetched, total int64) error) ([]*models.DomainCloudAWSAccountV1, int64, error) {
	req := falcon.WalkRequest{Want: falcon.Want(p.Limit, p.All, MaxAWSPage), MaxPage: MaxAWSPage, OnPage: onPage}
	ids, total, err := falcon.WalkOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		q := cloud_aws_registration.NewCloudRegistrationAwsQueryAccountsParams().WithContext(ctx)
		q.Limit = &limit
		q.Offset = &offset
		resp, _, err := c.CloudAwsRegistration.CloudRegistrationAwsQueryAccounts(q)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "CloudRegistrationAwsQueryAccounts")
		}
		if resp == nil || resp.Payload == nil {
			return nil, 0, nil
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return nil, 0, err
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
		return nil, 0, falcon.HandleAPIError(err, "CloudRegistrationAwsGetAccounts")
	}
	return resources, total, nil
}

// GetAWSAccounts returns the registered AWS accounts with the given account
// IDs, in batches of falcon.MaxIDsPerRequest. An ID that matches no account is
// left out. On success the result is never nil. A batch the API answers with
// no accounts payload, such as a multi-status response, adds no accounts.
func GetAWSAccounts(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.DomainCloudAWSAccountV1, error) {
	return falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.DomainCloudAWSAccountV1, error) {
		params := cloud_aws_registration.NewCloudRegistrationAwsGetAccountsParams().WithContext(ctx)
		params.Ids = batch
		resp, _, err := c.CloudAwsRegistration.CloudRegistrationAwsGetAccounts(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "CloudRegistrationAwsGetAccounts")
		}
		if resp == nil || resp.Payload == nil {
			return nil, nil
		}
		return resp.Payload.Resources, nil
	})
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
		return nil, falcon.HandleAPIError(err, "CloudRegistrationAwsCreateAccount")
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
		return nil, falcon.HandleAPIError(err, "CloudRegistrationAwsUpdateAccount")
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
		return falcon.HandleAPIError(err, "CloudRegistrationAwsDeleteAccount")
	}
	return nil
}
