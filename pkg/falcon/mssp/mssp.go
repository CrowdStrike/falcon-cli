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

// Package mssp calls the Falcon Flight Control (MSSP) APIs.
package mssp

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	msspapi "github.com/crowdstrike/gofalcon/falcon/client/mssp"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// pageSize is the number of child CIDs requested per QueryChildren page and
// per GetChildrenV2 batch.
const pageSize = int64(falcon.MaxIDsPerRequest)

// ListChildren returns every Flight Control child CID that the API client
// can access, in the API's order (last modified first). It pages through
// QueryChildren, then describes the IDs with GetChildrenV2 in batches. It
// never returns a nil slice on success.
//
// It takes no sort: QueryChildren accepts only last_modified_timestamp,
// which the child records don't include.
func ListChildren(ctx context.Context, c *client.CrowdStrikeAPISpecification) ([]*models.DomainChildLink, error) {
	ids, err := falcon.PageOffset(ctx, falcon.PageRequest{Limit: pageSize, All: true},
		func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
			params := msspapi.NewQueryChildrenParams().WithContext(ctx)
			params.Limit = &limit
			params.Offset = &offset

			resp, err := c.Mssp.QueryChildren(params)
			if err != nil {
				return nil, 0, falcon.HandleAPIError(err, "QueryChildren")
			}
			if resp == nil || resp.Payload == nil {
				return nil, 0, nil
			}
			var total int64
			if m := resp.Payload.Meta; m != nil && m.Pagination != nil {
				total = falcon.Deref(m.Pagination.Total)
			}
			return resp.Payload.Resources, total, nil
		})
	if err != nil {
		return nil, err
	}

	return GetChildren(ctx, c, ids)
}

// GetChildren describes the given child CIDs with GetChildrenV2, in batches.
// A CID the API client can't access, or that isn't a child CID, is left out
// of the result when the batch also has a known CID (the API answers HTTP
// 207). It never returns a nil slice on success.
//
// When no CID in a batch is known, the API answers HTTP 404, which gofalcon
// doesn't decode, so GetChildren returns it as an error. The API answers HTTP
// 400 for the whole batch if any ID is not a well-formed CID, so callers
// should check the format first.
func GetChildren(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.DomainChildLink, error) {
	children, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: int(pageSize)}, func(ctx context.Context, batch []string) ([]*models.DomainChildLink, error) {
		params := msspapi.NewGetChildrenV2Params().WithContext(ctx)
		params.Body = &models.MsaspecIdsRequest{Ids: batch}

		ok, multi, err := c.Mssp.GetChildrenV2(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "GetChildrenV2")
		}
		switch {
		case ok != nil && ok.Payload != nil:
			return ok.Payload.Resources, nil
		case multi != nil && multi.Payload != nil:
			return multi.Payload.Resources, nil
		}
		return nil, nil
	})
	if err != nil {
		return nil, err
	}
	if children == nil {
		children = []*models.DomainChildLink{}
	}
	return children, nil
}
