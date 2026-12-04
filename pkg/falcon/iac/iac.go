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

// Package iac calls the Falcon Cloud Security Infrastructure-as-Code (IaC)
// APIs.
package iac

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cspg_iacapi"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// maxListLimit is the page size List uses with All when Limit is unset or
// larger. The API documents no maximum; paging follows the reported total, so
// a smaller server-side cap is still paged.
const maxListLimit = int64(100)

// ListParams selects the IaC detections List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Limit is the page size. With All, 0 means the default maximum.
	Limit int64
	// Offset is the first result to fetch. 0 sends no offset.
	Offset int64
	// All fetches every page from Offset onwards instead of a single one.
	All bool
}

// List returns the IaC detections matching p, in API order. Without All it
// returns nil when the API returns no payload.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams) ([]*models.ModelsAPIDetectionResponse, error) {
	req := falcon.PageRequest{Offset: p.Offset, Limit: p.Limit, MaxLimit: maxListLimit, All: p.All}
	detections, err := falcon.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPIDetectionResponse, int64, error) {
		q := cspg_iacapi.NewCombinedDetectionsParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = &limit
		if offset > 0 {
			q.Offset = &offset
		}
		resp, err := c.CspgIacapi.CombinedDetections(q)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "CombinedDetections")
	}
	return detections, nil
}
