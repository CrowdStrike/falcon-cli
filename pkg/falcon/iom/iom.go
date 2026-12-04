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

const (
	// MaxListLimit is the largest Limit List accepts for a single page.
	MaxListLimit = int64(100)
	// maxQueryLimit is the largest page the IOM queries endpoint returns.
	maxQueryLimit = int64(1000)
)

// ListParams selects the IOM findings List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression.
	Sort string
	// Limit is the page size. With All, 0 means the API maximum.
	Limit int64
	// Offset is the first result of a single page. It is ignored with All.
	Offset int64
	// All fetches every page instead of a single one.
	All bool
}

// List returns the IOM findings matching p, in API order. It never returns a
// nil slice on success.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams) ([]*models.EvaluationsEvaluation, error) {
	// The queries endpoint pages with an after token; Offset only applies to
	// a single page, as the API accepts one or the other.
	queryPage := func(ctx context.Context, after string, limit int64) ([]string, string, error) {
		q := cloud_security_detections.NewCspmEvaluationsIomQueriesParams().WithContext(ctx)
		q.Limit = &limit
		q.Filter = falcon.StringPtr(p.Filter)
		q.Sort = falcon.StringPtr(p.Sort)
		if p.All {
			q.After = falcon.StringPtr(after)
		} else {
			q.Offset = &p.Offset
		}
		resp, err := c.CloudSecurityDetections.CspmEvaluationsIomQueries(q)
		if err != nil || resp.Payload == nil {
			return nil, "", err
		}
		var next string
		if resp.Payload.Meta != nil {
			next = resp.Payload.Meta.Next
		}
		return resp.Payload.Resources, next, nil
	}

	var (
		ids []string
		err error
	)
	if p.All {
		ids, err = falcon.PageToken(ctx, falcon.ClampLimit(p.Limit, maxQueryLimit), queryPage)
	} else {
		ids, _, err = queryPage(ctx, "", p.Limit)
	}
	if err != nil {
		return nil, falcon.HandleAPIError(err, "query IOM findings")
	}
	if len(ids) == 0 {
		return []*models.EvaluationsEvaluation{}, nil
	}

	resources, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.EvaluationsEvaluation, error) {
		e := cloud_security_detections.NewCspmEvaluationsIomEntitiesParams().WithContext(ctx)
		e.Ids = batch
		resp, err := c.CloudSecurityDetections.CspmEvaluationsIomEntities(e)
		if err != nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "get IOM findings")
	}
	return resources, nil
}
