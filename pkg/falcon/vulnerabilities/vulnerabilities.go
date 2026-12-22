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

// Package vulnerabilities calls the Falcon Container Security vulnerabilities
// APIs.
package vulnerabilities

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/container_vulnerabilities"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// MaxPage is the largest page the combined vulnerabilities endpoint
	// returns.
	MaxPage = int64(100)
	// maxDepth is the deepest offset+limit the endpoint accepts. Live, it
	// returns HTTP 500, not 400, past it.
	maxDepth = int64(10000)
)

// ListParams selects the container vulnerabilities List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Limit is the number of vulnerabilities to return. List fetches as many
	// pages as that takes. Values below 1 mean one full page. All overrides
	// it.
	Limit int64
	// All returns every match.
	All bool
}

// List returns the container vulnerabilities matching p, in API order, and
// the number of matches. onPage, when not nil, is called after every page
// with the results fetched so far and the total; an error from it stops the
// walk and List returns it unchanged. On success the result is never nil.
//
// A walk that needs more than 10,000 vulnerabilities fails after the first
// page with a *falcon.DepthError and no results. One that gets there only
// later, because the matches grew, returns the results so far with an error
// wrapping falcon.ErrMaxOffset.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) ([]*models.ModelsAPIVulnerabilityCombined, int64, error) {
	want := p.Limit
	if want < 1 {
		want = MaxPage
	}
	if p.All {
		want = 0
	}
	req := falcon.WalkRequest{Want: want, MaxPage: MaxPage, MaxDepth: maxDepth, OnPage: onPage}
	return falcon.WalkOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPIVulnerabilityCombined, int64, error) {
		q := container_vulnerabilities.NewReadCombinedVulnerabilitiesParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = &limit
		if offset > 0 {
			q.Offset = &offset
		}
		resp, err := c.ContainerVulnerabilities.ReadCombinedVulnerabilities(q)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "ReadCombinedVulnerabilities")
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}
