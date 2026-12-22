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

// Package compliance calls the Falcon Cloud Security compliance APIs:
// framework and rule posture summaries, and compliance controls.
package compliance

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_policies"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_compliance"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// FrameworkPosturesParams selects the framework posture summaries
// FrameworkPostures returns.
type FrameworkPosturesParams struct {
	// Filter is an FQL expression applied to both framework discovery and the
	// posture summaries.
	Filter string
	// IDs are the frameworks to summarize. When empty, the available
	// framework IDs are discovered first.
	IDs []string
}

// FrameworkPostures returns the compliance posture summaries of the
// frameworks selected by p. It returns an empty, non-nil slice when no
// framework matches or the API returns no payload.
func FrameworkPostures(ctx context.Context, c *client.CrowdStrikeAPISpecification, p FrameworkPosturesParams) ([]*models.ComplianceFrameworkSummary, error) {
	ids := p.IDs
	if len(ids) == 0 {
		qp := cloud_policies.NewQueryComplianceFrameworksParams().WithContext(ctx)
		qp.Filter = falcon.StringPtr(p.Filter)
		qr, err := c.CloudPolicies.QueryComplianceFrameworks(qp)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "query compliance frameworks")
		}
		if qr.Payload != nil {
			ids = qr.Payload.Resources
		}
	}
	if len(ids) == 0 {
		return []*models.ComplianceFrameworkSummary{}, nil
	}

	params := cloud_security_compliance.NewCloudComplianceFrameworkPostureSummariesParams().WithContext(ctx)
	params.Filter = falcon.StringPtr(p.Filter)
	params.Ids = ids
	res, err := c.CloudSecurityCompliance.CloudComplianceFrameworkPostureSummaries(params, repeatedIDs(ids))
	if err != nil {
		return nil, falcon.HandleAPIError(err, "get compliance framework posture summaries")
	}
	if res.Payload == nil {
		return []*models.ComplianceFrameworkSummary{}, nil
	}
	return res.Payload.Resources, nil
}

// RulePosturesParams selects the rule posture summaries RulePostures returns.
type RulePosturesParams struct {
	// Filter is an FQL expression applied to both rule discovery and the
	// posture summaries.
	Filter string
	// Limit is the maximum number of rule IDs to discover when IDs is empty.
	Limit int64
	// IDs are the rules to summarize. When empty, up to Limit rule IDs are
	// discovered first.
	IDs []string
}

// RulePostures returns the compliance posture summaries of the rules
// selected by p. It returns an empty, non-nil slice when no rule matches or
// the API returns no payload.
func RulePostures(ctx context.Context, c *client.CrowdStrikeAPISpecification, p RulePosturesParams) ([]*models.ComplianceRulePostureSummary, error) {
	ids := p.IDs
	if len(ids) == 0 {
		// The posture endpoint takes policy rule IDs. Compliance control IDs
		// are a different set, and it answers them with HTTP 404.
		qp := cloud_policies.NewQueryRuleParams().WithContext(ctx)
		qp.Filter = falcon.StringPtr(p.Filter)
		limit := p.Limit
		qp.Limit = &limit
		qr, err := c.CloudPolicies.QueryRule(qp)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "query policy rules")
		}
		if qr.Payload != nil {
			ids = qr.Payload.Resources
		}
	}
	if len(ids) == 0 {
		return []*models.ComplianceRulePostureSummary{}, nil
	}

	params := cloud_security_compliance.NewCloudComplianceRulePostureSummariesParams().WithContext(ctx)
	params.Filter = falcon.StringPtr(p.Filter)
	params.Ids = ids
	res, err := c.CloudSecurityCompliance.CloudComplianceRulePostureSummaries(params, repeatedIDs(ids))
	if err != nil {
		return nil, falcon.HandleAPIError(err, "get compliance rule posture summaries")
	}
	if res.Payload == nil {
		return []*models.ComplianceRulePostureSummary{}, nil
	}
	return res.Payload.Resources, nil
}
