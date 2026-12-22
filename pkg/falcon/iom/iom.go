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

// Package iom calls the Falcon Cloud Security Indicators of Misconfiguration
// (IOM) APIs.
package iom

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_detections"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// MaxQueryPage is the largest page of IDs the IOM queries endpoint returns.
// It lowers a larger limit to this with no error.
const MaxQueryPage = int64(1000)

// ListParams selects the IOM findings List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression.
	Sort string
	// Limit is the number of findings to return. List fetches as many pages
	// as that takes, and asks each page for no more than it still needs.
	// Values below 1 mean MaxQueryPage. All overrides it.
	Limit int64
	// All returns every matching finding.
	All bool
}

// ListResult is the outcome of a List call.
type ListResult struct {
	// Findings is the IOM records, in API order. It is never nil.
	Findings []*models.EvaluationsEvaluation
	// Total is the number of findings that match the filter, as the API
	// reports it.
	Total int64
}

// List returns the IOM findings matching p. It walks the IDs with the API's
// after token, which, unlike an offset, can go past 10,000 results, then
// fetches the records in batches of falcon.MaxIDsPerRequest. onPage, when not
// nil, is called after every page of IDs with the IDs fetched so far and the
// total; an error from it stops the walk and List returns it unchanged.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) (ListResult, error) {
	want := p.Limit
	if want < 1 {
		want = MaxQueryPage
	}
	if p.All {
		want = 0
	}

	ids, total, err := falcon.WalkToken(ctx, falcon.WalkRequest{Want: want, MaxPage: MaxQueryPage, OnPage: onPage}, queryPage(c, p.Filter, p.Sort))
	if err != nil {
		return ListResult{}, err
	}
	if len(ids) == 0 {
		return ListResult{Findings: []*models.EvaluationsEvaluation{}, Total: total}, nil
	}

	findings, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.EvaluationsEvaluation, error) {
		e := cloud_security_detections.NewCspmEvaluationsIomEntitiesParams().WithContext(ctx)
		e.Ids = batch
		resp, err := c.CloudSecurityDetections.CspmEvaluationsIomEntities(e)
		if err != nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return ListResult{}, falcon.HandleAPIError(err, "get IOM findings")
	}
	return ListResult{Findings: findings, Total: total}, nil
}

// queryPage returns a falcon.TokenWalkFunc that fetches one page of IDs from
// GET /cloud-security-evaluations/queries/ioms/v1. It pages with after, never
// offset: the API rejects the two together, and an offset of 10,000 or more.
// The next token is meta.next, and the total is meta.pagination.total.
func queryPage(c *client.CrowdStrikeAPISpecification, filter, sort string) falcon.TokenWalkFunc[string] {
	return func(ctx context.Context, after string, limit int64) ([]string, string, int64, error) {
		q := cloud_security_detections.NewCspmEvaluationsIomQueriesParams().WithContext(ctx)
		q.Limit = &limit
		q.Filter = falcon.StringPtr(filter)
		q.Sort = falcon.StringPtr(sort)
		q.After = falcon.StringPtr(after)
		resp, err := c.CloudSecurityDetections.CspmEvaluationsIomQueries(q)
		if err != nil {
			return nil, "", 0, falcon.HandleAPIError(err, "query IOM findings")
		}
		if resp.Payload == nil {
			return nil, "", 0, nil
		}
		var next string
		var total int64
		if meta := resp.Payload.Meta; meta != nil {
			next = meta.Next
			if meta.Pagination != nil {
				total = falcon.Deref(meta.Pagination.Total)
			}
		}
		return resp.Payload.Resources, next, total, nil
	}
}
