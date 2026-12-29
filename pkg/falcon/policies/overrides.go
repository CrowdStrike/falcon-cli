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

package policies

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// OverrideTypes are the override_type values the API takes. The API names
// them in its error for any other value, and takes them only in lower case.
var OverrideTypes = []string{"disable", "severity", "notification", "suppression"}

// GetOverrides returns the rule overrides with the given UUIDs, in batches of
// falcon.MaxIDsPerRequest. A UUID that matches no override is left out.
func GetOverrides(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.ApimodelsRuleOverride, error) {
	return falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.ApimodelsRuleOverride, error) {
		params := cloud_policies.NewGetRuleOverrideParams().WithContext(ctx)
		params.Ids = batch
		resp, err := c.CloudPolicies.GetRuleOverride(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "GetRuleOverride")
		}
		if resp.Payload == nil {
			return nil, nil
		}
		return resp.Payload.Resources, nil
	})
}

// CreateOverrideParams describes the rule override CreateOverride creates.
type CreateOverrideParams struct {
	// RuleID is the UUID of the rule to override.
	RuleID string
	// OverrideType is one of OverrideTypes.
	OverrideType string
	// Crn is the cloud resource name or account scope.
	Crn string
	// TargetRegion is the region the override applies to; "*" means all.
	TargetRegion string
	// Reason is the reason for the override.
	Reason string
	// Comment is a free-form comment.
	Comment string
	// Details is the override details JSON.
	Details string
}

// CreateOverride creates a rule override and returns the IDs the API reports
// as created.
func CreateOverride(ctx context.Context, c *client.CrowdStrikeAPISpecification, p CreateOverrideParams) ([]string, error) {
	params := cloud_policies.NewCreateRuleOverrideParams().WithContext(ctx)
	params.Body = &models.CommonCreateRuleOverrideRequest{
		Overrides: []*models.CommonSingleCreateRuleOverrideRequest{
			{
				RuleID:           &p.RuleID,
				OverrideType:     &p.OverrideType,
				Crn:              &p.Crn,
				TargetRegion:     &p.TargetRegion,
				Reason:           &p.Reason,
				Comment:          &p.Comment,
				OverridesDetails: &p.Details,
			},
		},
	}

	resp, err := c.CloudPolicies.CreateRuleOverride(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "CreateRuleOverride")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// DeleteOverrides deletes the rule overrides with the given UUIDs.
func DeleteOverrides(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) error {
	params := cloud_policies.NewDeleteRuleOverrideParams().WithContext(ctx)
	params.Ids = ids
	ok, noContent, err := c.CloudPolicies.DeleteRuleOverride(params)
	if noContent != nil {
		return falcon.ItemsResult("DeleteRuleOverride", ids, noContent, err)
	}
	return falcon.ItemsResult("DeleteRuleOverride", ids, ok, err)
}
