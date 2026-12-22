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

// Package risks calls the Falcon Cloud Security cloud risks APIs.
package risks

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// MaxPage is the largest page the combined cloud risks endpoint returns. Live,
// it lowers a larger limit to this without an error.
const MaxPage = int64(1000)

// ListParams selects the cloud risks List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression.
	Sort string
	// Limit is the number of risks to return. List fetches as many pages as
	// that takes. Values below 1 mean one full page. All overrides it.
	Limit int64
	// All returns every match.
	All bool
}

// List returns the cloud risks matching p, in API order, and the number of
// matches. onPage, when not nil, is called after every page with the results
// fetched so far and the total; an error from it stops the walk and List
// returns it unchanged. On success the result is never nil.
//
// The endpoint has no known depth window: live, it accepts any offset.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) ([]*models.RisksUnionCloudRisk, int64, error) {
	want := p.Limit
	if want < 1 {
		want = MaxPage
	}
	if p.All {
		want = 0
	}
	req := falcon.WalkRequest{Want: want, MaxPage: MaxPage, OnPage: onPage}
	return falcon.WalkOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]*models.RisksUnionCloudRisk, int64, error) {
		q := cloud_security.NewCombinedCloudRisksParams().WithContext(ctx)
		q.Limit = &limit
		q.Offset = &offset
		q.Filter = falcon.StringPtr(p.Filter)
		q.Sort = falcon.StringPtr(p.Sort)
		resp, err := c.CloudSecurity.CombinedCloudRisks(q)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "list cloud risks")
		}
		if resp.Payload == nil {
			return nil, 0, nil
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}
