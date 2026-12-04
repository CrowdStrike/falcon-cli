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

// Package policies calls the Falcon Cloud Security policy rules and rule
// overrides APIs.
package policies

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// maxQueryLimit is the largest page the rules queries endpoint returns.
const maxQueryLimit = int64(500)

// ListRulesParams selects the policy rules ListRules returns.
type ListRulesParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression.
	Sort string
	// Limit is the page size. With All, 0 means the API maximum.
	Limit int64
	// Offset is the first result to fetch.
	Offset int64
	// All fetches every page from Offset onwards instead of a single one.
	All bool
}

// ListRules returns the policy rules matching p, in API order. It returns a
// nil slice when the query matched no rule IDs, and a non-nil slice
// otherwise.
func ListRules(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListRulesParams) ([]*models.ApimodelsRule, error) {
	req := falcon.PageRequest{Offset: p.Offset, Limit: p.Limit, MaxLimit: maxQueryLimit, All: p.All}
	ids, err := falcon.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		q := cloud_policies.NewQueryRuleParams().WithContext(ctx)
		q.Limit = &limit
		q.Offset = &offset
		q.Filter = falcon.StringPtr(p.Filter)
		q.Sort = falcon.StringPtr(p.Sort)
		resp, err := c.CloudPolicies.QueryRule(q)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "query policy rules")
	}
	if len(ids) == 0 {
		return nil, nil
	}

	rules, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.ApimodelsRule, error) {
		g := cloud_policies.NewGetRuleParams().WithContext(ctx)
		g.Ids = batch
		resp, err := c.CloudPolicies.GetRule(g)
		if err != nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "get policy rules")
	}
	return rules, nil
}

// GetRules returns the policy rules with the given UUIDs in a single request.
func GetRules(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.ApimodelsRule, error) {
	params := cloud_policies.NewGetRuleParams().WithContext(ctx)
	params.Ids = ids
	resp, err := c.CloudPolicies.GetRule(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "get policy rules")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// CreateRuleParams describes the policy rule CreateRule creates.
type CreateRuleParams struct {
	// Name is the rule name.
	Name string
	// Description is the rule description.
	Description string
	// Provider is the cloud provider, such as AWS.
	Provider string
	// Domain is the rule domain, such as CSPM.
	Domain string
	// Logic is the rule logic expression. Empty sends "true".
	Logic string
}

// CreateRule creates a policy rule and returns the rules the API reports as
// created.
func CreateRule(ctx context.Context, c *client.CrowdStrikeAPISpecification, p CreateRuleParams) ([]*models.ApimodelsRule, error) {
	logic := p.Logic
	if logic == "" {
		logic = "true"
	}

	params := cloud_policies.NewCreateRuleMixin0Params().WithContext(ctx)
	params.Body = &models.CommonCreateRuleRequest{
		Name:        &p.Name,
		Description: &p.Description,
		Provider:    &p.Provider,
		Domain:      &p.Domain,
		Logic:       &logic,
	}

	resp, err := c.CloudPolicies.CreateRuleMixin0(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "create policy rule")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// UpdateRuleParams describes the change UpdateRule makes. A nil field is not
// set in the request.
type UpdateRuleParams struct {
	// ID is the UUID of the rule to update.
	ID string
	// Name is the new rule name.
	Name *string
	// Description is the new rule description.
	Description *string
	// Severity is the new severity level, 1 (Informational) to 4 (Critical).
	// The API model always sends severity, so nil sends 0.
	Severity *int64
}

// UpdateRule updates a policy rule and returns the rules the API reports as
// updated.
func UpdateRule(ctx context.Context, c *client.CrowdStrikeAPISpecification, p UpdateRuleParams) ([]*models.ApimodelsRule, error) {
	body := &models.CommonUpdateRuleRequest{
		UUID: &p.ID,
	}
	if p.Name != nil {
		body.Name = *p.Name
	}
	if p.Description != nil {
		body.Description = *p.Description
	}
	if p.Severity != nil {
		body.Severity = *p.Severity
	}

	params := cloud_policies.NewUpdateRuleParams().WithContext(ctx)
	params.Body = body

	resp, err := c.CloudPolicies.UpdateRule(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "update policy rule")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// DeleteRules deletes the policy rules with the given UUIDs.
func DeleteRules(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) error {
	params := cloud_policies.NewDeleteRuleMixin0Params().WithContext(ctx)
	params.Ids = ids
	if _, err := c.CloudPolicies.DeleteRuleMixin0(params); err != nil {
		return falcon.HandleAPIError(err, "delete policy rules")
	}
	return nil
}
