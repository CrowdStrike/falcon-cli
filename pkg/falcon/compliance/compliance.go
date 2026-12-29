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
	"net/http"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_policies"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_compliance"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// MaxIDsPage is the largest page the framework and policy rule queries
	// return. Live, both reject a larger limit with HTTP 400.
	MaxIDsPage = int64(500)
	// MaxFrameworkIDs is the most IDs the framework posture summaries
	// endpoint takes in one request. Live, 21 gives HTTP 400.
	MaxFrameworkIDs = 20
	// MaxRuleIDs is the most IDs the rule posture summaries endpoint takes
	// in one request. Live, 351 gives HTTP 400.
	MaxRuleIDs = 350
)

// PosturesParams selects the posture summaries FrameworkPostures and
// RulePostures return.
type PosturesParams struct {
	// Filter is an FQL expression for the ID query: framework fields
	// (compliance_framework_*) or policy rule fields (rule_*). The posture
	// summaries get no filter.
	Filter string
	// Limit is the number of summaries to return. The walk fetches as many
	// pages of IDs as that takes. Values below 1 mean one full page. All
	// overrides it.
	Limit int64
	// All returns every match.
	All bool
	// IDs, when set, are the frameworks or rules to summarize. Then there is
	// no ID query, and Filter, Limit and All are not used.
	IDs []string
}

// FrameworkPostures returns the posture summaries of the compliance
// frameworks that p selects, and the number of frameworks that match (0 with
// p.IDs). It walks the framework IDs, then fetches the summaries in batches
// of MaxFrameworkIDs. onPage, when not nil, is called after every page of
// IDs with the IDs fetched so far and the total; an error from it stops the
// walk and FrameworkPostures returns it unchanged. On success the result is
// never nil.
//
// The query has no known depth window; live, it accepts any offset.
func FrameworkPostures(ctx context.Context, c *client.CrowdStrikeAPISpecification, p PosturesParams, onPage func(fetched, total int64) error) ([]*models.ComplianceFrameworkSummary, int64, error) {
	query := func(ctx context.Context, offset, limit int64) (*models.CommonQueryResponse, error) {
		q := cloud_policies.NewQueryComplianceFrameworksParams().WithContext(ctx).WithLimit(&limit).WithOffset(&offset).WithFilter(falcon.StringPtr(p.Filter))
		resp, err := c.CloudPolicies.QueryComplianceFrameworks(q)
		if err != nil {
			return nil, err
		}
		return resp.Payload, nil
	}
	summaries := func(ctx context.Context, ids []string) ([]*models.ComplianceFrameworkSummary, error) {
		q := cloud_security_compliance.NewCloudComplianceFrameworkPostureSummariesParams().WithContext(ctx).WithIds(ids)
		resp, err := c.CloudSecurityCompliance.CloudComplianceFrameworkPostureSummaries(q, repeatedIDs(ids))
		if err != nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	}
	return postures(ctx, p, onPage, frameworkOps, query, summaries)
}

// RulePostures returns the posture summaries of the policy rules that p
// selects, and the number of rules that match (0 with p.IDs). It walks the
// rule IDs with the policy rules query, then fetches the summaries in
// batches of MaxRuleIDs. The posture endpoint takes policy rule IDs;
// compliance control IDs are a different set, and it answers them with HTTP
// 404. onPage is as for FrameworkPostures. On success the result is never
// nil.
//
// The query has no known depth window; live, it accepts any offset.
func RulePostures(ctx context.Context, c *client.CrowdStrikeAPISpecification, p PosturesParams, onPage func(fetched, total int64) error) ([]*models.ComplianceRulePostureSummary, int64, error) {
	query := func(ctx context.Context, offset, limit int64) (*models.CommonQueryResponse, error) {
		q := cloud_policies.NewQueryRuleParams().WithContext(ctx).WithLimit(&limit).WithOffset(&offset).WithFilter(falcon.StringPtr(p.Filter))
		resp, err := c.CloudPolicies.QueryRule(q)
		if err != nil {
			return nil, err
		}
		return resp.Payload, nil
	}
	summaries := func(ctx context.Context, ids []string) ([]*models.ComplianceRulePostureSummary, error) {
		q := cloud_security_compliance.NewCloudComplianceRulePostureSummariesParams().WithContext(ctx).WithIds(ids)
		resp, err := c.CloudSecurityCompliance.CloudComplianceRulePostureSummaries(q, repeatedIDs(ids))
		if err != nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	}
	return postures(ctx, p, onPage, ruleOps, query, summaries)
}

// postureOps names the two calls of a posture list in errors, and gives
// the most IDs the summaries call takes.
type postureOps struct {
	query, summaries string
	batch            int
}

var (
	frameworkOps = postureOps{query: "QueryComplianceFrameworks", summaries: "CloudComplianceFrameworkPostureSummaries", batch: MaxFrameworkIDs}
	ruleOps      = postureOps{query: "QueryRule", summaries: "CloudComplianceRulePostureSummaries", batch: MaxRuleIDs}
)

// postures walks the IDs that p selects with query, or takes p.IDs, then
// fetches their summaries in batches of ops.batch IDs.
func postures[T any](ctx context.Context, p PosturesParams, onPage func(fetched, total int64) error, ops postureOps,
	query func(ctx context.Context, offset, limit int64) (*models.CommonQueryResponse, error),
	summaries func(ctx context.Context, ids []string) ([]T, error),
) ([]T, int64, error) {
	ids, total, err := walkIDs(ctx, p, onPage, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		resp, err := query(ctx, offset, limit)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, ops.query)
		}
		if resp == nil {
			return nil, 0, nil
		}
		return resp.Resources, falcon.MetaTotal(resp.Meta), nil
	})
	if err != nil {
		return nil, 0, err
	}
	// FetchBatched never returns nil on success, so no match prints [].
	fetch := summaries
	if len(p.IDs) > 0 {
		fetch = func(ctx context.Context, batch []string) ([]T, error) {
			return oneByOneOn404(ctx, batch, summaries)
		}
	}
	got, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: ops.batch}, fetch)
	if err != nil {
		return nil, 0, falcon.HandleAPIError(err, ops.summaries)
	}
	return got, total, nil
}

// oneByOneOn404 calls summaries with batch. The posture endpoints answer a
// whole batch with HTTP 404 when one ID is unknown, so after a 404 it asks
// for each ID alone and leaves out the IDs that get a 404; the get then
// reports them as not found. When every ID gets a 404, the 404 is not about
// one ID (the tenant may not have the feature), so it returns the batch's
// error.
func oneByOneOn404[T any](ctx context.Context, batch []string, summaries func(ctx context.Context, ids []string) ([]T, error)) ([]T, error) {
	got, err := summaries(ctx, batch)
	if len(batch) < 2 || !isNotFound(err) {
		return got, err
	}
	batchErr := err
	got = nil
	found := false
	for _, id := range batch {
		one, err := summaries(ctx, []string{id})
		switch {
		case isNotFound(err):
			continue
		case err != nil:
			return nil, err
		}
		found = true
		got = append(got, one...)
	}
	if !found {
		return nil, batchErr
	}
	return got, nil
}

func isNotFound(err error) bool {
	code, ok := falcon.StatusCode(err)
	return ok && code == http.StatusNotFound
}

// walkIDs returns p.IDs, or walks query for the IDs that p selects.
func walkIDs(ctx context.Context, p PosturesParams, onPage func(fetched, total int64) error, query falcon.OffsetPageFunc[string]) ([]string, int64, error) {
	if len(p.IDs) > 0 {
		return p.IDs, 0, nil
	}
	return falcon.WalkOffset(ctx, falcon.WalkRequest{Want: falcon.Want(p.Limit, p.All, MaxIDsPage), MaxPage: MaxIDsPage, OnPage: onPage}, query)
}
