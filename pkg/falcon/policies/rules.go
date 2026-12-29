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
	"strconv"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
)

// MaxPage is the largest page the rules queries endpoint returns. Live, it
// rejects a larger limit with HTTP 400.
const MaxPage = int64(500)

// The values of the fixed-value fields of a custom rule, in the case the API
// expects: the docs say the values are case sensitive. Live custom rules use
// only these.
var (
	// Providers are the provider values of a custom rule.
	Providers = []string{"AWS", "Azure", "GCP", "OCI", "ASPM", "Kubernetes", "General"}
	// Domains are the domain values of a custom rule.
	Domains = []string{"CSPM", "Runtime"}
	// Severities are the names of the rule severity levels, by the number
	// the API uses: 0 is the most severe. The suppression rule filter sends
	// the number as a string.
	Severities = []string{"Critical", "High", "Medium", "Informational"}
)

// ListRulesParams selects the policy rules ListRules returns.
type ListRulesParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression.
	Sort string
	// Limit is the number of rules to return. ListRules fetches as many pages
	// of IDs as that takes. Values below 1 mean one full page. All overrides
	// it.
	Limit int64
	// All returns every match.
	All bool
}

// ListRules returns the policy rules matching p, in API order, and the
// number of matches. It walks the rule IDs, then fetches the rules in
// batches. onPage, when not nil, is called after every page of IDs with the
// IDs fetched so far and the total; an error from it stops the walk and
// ListRules returns it unchanged. On success the result is never nil.
//
// The endpoint has no known depth window: live, it accepts any offset.
func ListRules(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListRulesParams, onPage func(fetched, total int64) error) ([]*models.ApimodelsRule, int64, error) {
	req := falcon.WalkRequest{Want: falcon.Want(p.Limit, p.All, MaxPage), MaxPage: MaxPage, OnPage: onPage}
	ids, total, err := falcon.WalkOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		q := cloud_policies.NewQueryRuleParams().WithContext(ctx)
		q.Limit = &limit
		q.Offset = &offset
		q.Filter = falcon.StringPtr(p.Filter)
		q.Sort = falcon.StringPtr(p.Sort)
		resp, err := c.CloudPolicies.QueryRule(q)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "QueryRule")
		}
		if resp.Payload == nil {
			return nil, 0, nil
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return nil, 0, err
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
		return nil, 0, falcon.HandleAPIError(err, "GetRule")
	}
	return rules, total, nil
}

// GetRules returns the policy rules with the given UUIDs, in batches of
// falcon.MaxIDsPerRequest. A UUID that matches no rule is left out.
func GetRules(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.ApimodelsRule, error) {
	return falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.ApimodelsRule, error) {
		params := cloud_policies.NewGetRuleParams().WithContext(ctx)
		params.Ids = batch
		resp, err := c.CloudPolicies.GetRule(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "GetRule")
		}
		if resp.Payload == nil {
			return nil, nil
		}
		return resp.Payload.Resources, nil
	})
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
		return nil, falcon.HandleAPIError(err, "CreateRuleMixin0")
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
	// Severity is the new severity level: 0 is critical, 1 high, 2 medium and
	// 3 informational.
	Severity *int64
}

// updateRuleBody is the UpdateRule request with only the fields that are set.
// The gofalcon model, CommonUpdateRuleRequest, has no omitempty on severity,
// attack_types, controls and rule_logic_list. So it always sends severity 0
// (critical) and null lists, and an update of the name alone would make the
// rule critical.
type updateRuleBody struct {
	UUID        string  `json:"uuid"`
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Severity    *int64  `json:"severity,omitempty"`
}

type updateRuleParams struct {
	body *updateRuleBody
}

func (p *updateRuleParams) WriteToRequest(r runtime.ClientRequest, _ strfmt.Registry) error {
	return r.SetBodyParam(p.body)
}

// UpdateRule updates a policy rule and returns the rules the API reports as
// updated.
func UpdateRule(ctx context.Context, c *client.CrowdStrikeAPISpecification, p UpdateRuleParams) ([]*models.ApimodelsRule, error) {
	body := &updateRuleBody{UUID: p.ID, Name: p.Name, Description: p.Description, Severity: p.Severity}

	params := cloud_policies.NewUpdateRuleParams().WithContext(ctx)
	resp, err := c.CloudPolicies.UpdateRule(params, func(op *runtime.ClientOperation) {
		op.Params = &updateRuleParams{body: body}
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "UpdateRule")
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
	resp, err := c.CloudPolicies.DeleteRuleMixin0(params)
	return falcon.ItemsResult("DeleteRuleMixin0", ids, resp, err)
}

// SeverityName returns the name of the rule severity level n, or n itself
// for a level the CLI doesn't know.
func SeverityName(n int64) string {
	if n >= 0 && n < int64(len(Severities)) {
		return Severities[n]
	}
	return strconv.FormatInt(n, 10)
}

// SeverityLevel returns the number of the severity level named name, in any
// case, or false.
func SeverityLevel(name string) (int64, bool) {
	for i, s := range Severities {
		if strings.EqualFold(s, name) {
			return int64(i), true
		}
	}
	return 0, false
}
