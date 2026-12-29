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

// Package suppression calls the Falcon Cloud Security suppression rule APIs.
package suppression

import (
	"context"
	"fmt"
	"time"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
)

// MaxPage is the largest page the suppression rule queries endpoint returns,
// as the spec and the docs give it. Live, it accepts up to 100 and rejects a
// larger limit with HTTP 400.
const MaxPage = int64(50)

// The values of the fixed-value fields of a suppression rule, in the case
// the API stores. The docs list them, and live rules use only these.
var (
	// Reasons are the suppression_reason values.
	Reasons = []string{"false-positive", "accept-risk", "compensating-control"}
	// CloudProviders are the scope_asset_filter cloud_providers values.
	CloudProviders = []string{"aws", "azure", "gcp", "oci"}
	// RuleOrigins are the rule_selection_filter rule_origins values.
	RuleOrigins = []string{"Default", "Custom"}
)

// ListParams selects the suppression rules List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression.
	Sort string
	// Limit is the number of rules to return. List fetches as many pages of
	// IDs as that takes. Values below 1 mean one full page. All overrides it.
	Limit int64
	// All returns every match.
	All bool
}

// List returns the suppression rules matching p, in API order, and the
// number of matches. It walks the rule IDs, then fetches the rules in batches.
// onPage, when not nil, is called after every page of IDs with the IDs
// fetched so far and the total; an error from it stops the walk and List
// returns it unchanged. On success the result is never nil.
//
// The endpoint has no known depth window: live, it accepts any offset.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) ([]*models.ApimodelsSuppressionRule, int64, error) {
	req := falcon.WalkRequest{Want: falcon.Want(p.Limit, p.All, MaxPage), MaxPage: MaxPage, OnPage: onPage}
	ids, total, err := falcon.WalkOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		q := cloud_policies.NewQuerySuppressionRulesParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Sort = falcon.StringPtr(p.Sort)
		q.Limit = &limit
		q.Offset = &offset
		resp, err := c.CloudPolicies.QuerySuppressionRules(q)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "QuerySuppressionRules")
		}
		if resp.Payload == nil {
			return nil, 0, nil
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return nil, 0, err
	}
	rules, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.ApimodelsSuppressionRule, error) {
		return getRules(ctx, c, batch)
	})
	if err != nil {
		return nil, 0, falcon.HandleAPIError(err, "GetSuppressionRules")
	}
	return rules, total, nil
}

// Get returns the suppression rules with the given IDs, in batches of
// falcon.MaxIDsPerRequest. An ID that matches no rule is left out.
func Get(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.ApimodelsSuppressionRule, error) {
	rules, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.ApimodelsSuppressionRule, error) {
		return getRules(ctx, c, batch)
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "GetSuppressionRules")
	}
	return rules, nil
}

func getRules(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.ApimodelsSuppressionRule, error) {
	p := cloud_policies.NewGetSuppressionRulesParams().WithContext(ctx)
	p.Ids = ids
	resp, err := c.CloudPolicies.GetSuppressionRules(p)
	if err != nil || resp.Payload == nil {
		return nil, err
	}
	return resp.Payload.Resources, nil
}

// CreateParams describes the suppression rule Create creates.
type CreateParams struct {
	Name              string
	Description       string
	Domain            string
	Subdomain         string
	SuppressionReason string
	// Comment is the suppression comment.
	Comment string
	// Expires is the suppression expiration date, in RFC 3339, or "".
	Expires string
	// Rules selects the rules the suppression applies to. When it is
	// empty, the rule applies to all rules.
	Rules models.ApimodelsRuleSelectionFilter
	// Scope selects the assets the suppression applies to. When it is
	// empty, the rule applies to all assets.
	Scope models.SuppressionrulesScopeAssetFilter
}

// The rule_selection_type and scope_type values Create sends.
const (
	allRules            = "all_rules"
	ruleSelectionFilter = "rule_selection_filter"
	allAssets           = "all_assets"
	assetFilter         = "asset_filter"
)

// isEmptyRules reports whether f selects rules by no field.
func isEmptyRules(f models.ApimodelsRuleSelectionFilter) bool {
	return len(f.RuleIds)+len(f.RuleNames)+len(f.RuleOrigins)+len(f.RuleProviders)+
		len(f.RuleResourceTypeNames)+len(f.RuleRiskFactors)+len(f.RuleServices)+len(f.RuleSeverities) == 0
}

func isEmptyScope(f models.SuppressionrulesScopeAssetFilter) bool {
	return len(f.AccountIds)+len(f.CloudGroupIds)+len(f.CloudProviders)+len(f.Regions)+len(f.ResourceIds)+
		len(f.ResourceNames)+len(f.ResourceTypes)+len(f.ServiceCategories)+len(f.Tags) == 0
}

// CreateBody returns the request body of Create. The rule selection type is
// rule_selection_filter with the filter when p.Rules selects by a field,
// and all_rules when it doesn't; the scope type is asset_filter or
// all_assets in the same way.
func CreateBody(p CreateParams) *models.SuppressionrulesCreateSuppressionRuleRequest {
	body := &models.SuppressionrulesCreateSuppressionRuleRequest{
		Name:                      &p.Name,
		Description:               p.Description,
		Domain:                    &p.Domain,
		Subdomain:                 &p.Subdomain,
		SuppressionReason:         &p.SuppressionReason,
		SuppressionComment:        p.Comment,
		SuppressionExpirationDate: p.Expires,
		RuleSelectionType:         falcon.StringPtr(allRules),
		ScopeType:                 falcon.StringPtr(allAssets),
	}
	if !isEmptyRules(p.Rules) {
		body.RuleSelectionType = falcon.StringPtr(ruleSelectionFilter)
		body.RuleSelectionFilter = &p.Rules
	}
	if !isEmptyScope(p.Scope) {
		body.ScopeType = falcon.StringPtr(assetFilter)
		body.ScopeAssetFilter = &p.Scope
	}
	return body
}

// Create creates a suppression rule and returns the IDs the API reports as
// created.
func Create(ctx context.Context, c *client.CrowdStrikeAPISpecification, p CreateParams) ([]string, error) {
	params := cloud_policies.NewCreateSuppressionRuleParams().WithContext(ctx)
	params.Body = CreateBody(p)

	resp, err := c.CloudPolicies.CreateSuppressionRule(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "CreateSuppressionRule")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// UpdateParams describes a change to one suppression rule. A nil field is
// left unchanged.
type UpdateParams struct {
	// ID is the suppression rule to update.
	ID string
	// Name is the new name. An empty name is not sent.
	Name *string
	// Description is the new description. When nil, the request carries a
	// null description, as the API model requires the key.
	Description *string
	// SuppressionReason is the new reason. An empty reason is not sent.
	SuppressionReason *string
	// SuppressionExpirationDate is the new expiration date (YYYY-MM-DD). An
	// empty date is not sent.
	SuppressionExpirationDate *string
}

// updateBody is the body of an update. The gofalcon model,
// SuppressionrulesUpdateSuppressionRuleRequest, has no omitempty on
// description and suppression_comment, so it sends them as null when they
// are not set, which can clear them. This body sends only the fields set.
type updateBody struct {
	ID                        string  `json:"id"`
	Name                      *string `json:"name,omitempty"`
	Description               *string `json:"description,omitempty"`
	SuppressionReason         *string `json:"suppression_reason,omitempty"`
	SuppressionExpirationDate *string `json:"suppression_expiration_date,omitempty"`
}

type updateParams struct {
	body *updateBody
}

func (p *updateParams) WriteToRequest(r runtime.ClientRequest, _ strfmt.Registry) error {
	return r.SetBodyParam(p.body)
}

// Update changes the fields of p that are set, and returns the rule the API
// reports.
func Update(ctx context.Context, c *client.CrowdStrikeAPISpecification, p UpdateParams) (*models.ApimodelsSuppressionRule, error) {
	body := &updateBody{
		ID:                        p.ID,
		Name:                      p.Name,
		Description:               p.Description,
		SuppressionReason:         p.SuppressionReason,
		SuppressionExpirationDate: p.SuppressionExpirationDate,
	}
	params := cloud_policies.NewUpdateSuppressionRuleParams().WithContext(ctx)
	resp, err := c.CloudPolicies.UpdateSuppressionRule(params, func(op *runtime.ClientOperation) {
		op.Params = &updateParams{body: body}
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "UpdateSuppressionRule")
	}
	if resp.Payload == nil || len(resp.Payload.Resources) == 0 {
		return nil, nil
	}
	return resp.Payload.Resources[0], nil
}

// Delete removes the suppression rules with the given IDs.
func Delete(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) error {
	p := cloud_policies.NewDeleteSuppressionRulesParams().WithContext(ctx)
	p.Ids = ids
	resp, err := c.CloudPolicies.DeleteSuppressionRules(p)
	return falcon.ItemsResult("DeleteSuppressionRules", ids, resp, err)
}

// ExpirationDate returns the suppression_expiration_date value of s: s
// itself when it is RFC 3339, and the end of the day in UTC when it is
// YYYY-MM-DD.
func ExpirationDate(s string) (string, error) {
	if _, err := time.Parse(time.RFC3339, s); err == nil {
		return s, nil
	}
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return "", fmt.Errorf("%q is not YYYY-MM-DD or RFC 3339", s)
	}
	return d.Add(24*time.Hour - time.Second).Format(time.RFC3339), nil
}
