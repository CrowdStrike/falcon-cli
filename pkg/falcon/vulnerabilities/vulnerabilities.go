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
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/container_vulnerabilities"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// maxListLimit is the largest page the combined vulnerabilities endpoint
	// returns.
	maxListLimit = int64(100)
	// maxListOffset is the largest offset+limit the container security
	// combined endpoints accept.
	maxListOffset = int64(10000)
)

// ListParams selects the container vulnerabilities List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Limit is the page size. With All, 0 means the API maximum.
	Limit int64
	// Offset is the first result to fetch. 0 sends no offset.
	Offset int64
	// All fetches every page from Offset onwards instead of a single one.
	All bool
	// MaxResults, when positive, stops an All walk at this many results.
	MaxResults int64
}

// List returns the container vulnerabilities matching p, in API order. On
// success it never returns a nil slice.
//
// With All, paging stops at p.MaxResults or at the deepest offset the API
// accepts; List then returns the results fetched so far together with an
// error wrapping falcon.ErrMaxResults or falcon.ErrMaxOffset, which is not
// passed through falcon.HandleAPIError.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams) ([]*models.ModelsAPIVulnerabilityCombined, error) {
	req := falcon.PageRequest{Offset: p.Offset, Limit: p.Limit, MaxLimit: maxListLimit, MaxOffset: maxListOffset, MaxResults: p.MaxResults, All: p.All}
	vulns, err := falcon.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPIVulnerabilityCombined, int64, error) {
		q := container_vulnerabilities.NewReadCombinedVulnerabilitiesParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = &limit
		if offset > 0 {
			q.Offset = &offset
		}
		resp, err := c.ContainerVulnerabilities.ReadCombinedVulnerabilities(q)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil && !errors.Is(err, falcon.ErrMaxOffset) && !errors.Is(err, falcon.ErrMaxResults) {
		return nil, falcon.HandleAPIError(err, "ReadCombinedVulnerabilities")
	}
	if vulns == nil {
		vulns = []*models.ModelsAPIVulnerabilityCombined{}
	}
	return vulns, err
}
