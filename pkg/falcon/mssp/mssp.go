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
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	msspapi "github.com/crowdstrike/gofalcon/falcon/client/mssp"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/runtime"
)

// MaxListPage is the number of child CIDs ListChildren asks QueryChildren
// for per page. It is also the GetChildrenV2 batch size, so each page of IDs
// is described with one request.
const MaxListPage = int64(falcon.MaxIDsPerRequest)

// ListParams selects the child CIDs ListChildren returns.
type ListParams struct {
	// Limit is the number of child CIDs to return. ListChildren fetches as
	// many pages as that takes. Values below 1 mean MaxListPage. All
	// overrides it.
	Limit int64
	// All returns every child CID.
	All bool
}

// ListChildren returns the Flight Control child CIDs that the API client
// can access, in the order QueryChildren returns their IDs, and the number
// of children the API reports. It walks the IDs first, then describes them
// with GetChildrenV2 in batches. onPage, when not nil, is called after every
// page of IDs with the IDs fetched so far and the total; an error from it
// stops the walk and ListChildren returns it unchanged. On success the
// result is never nil.
//
// It takes no sort: QueryChildren accepts only last_modified_timestamp,
// which the child records don't include.
func ListChildren(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) ([]*models.DomainChildLink, int64, error) {
	req := falcon.WalkRequest{Want: falcon.Want(p.Limit, p.All, MaxListPage), MaxPage: MaxListPage, OnPage: onPage}
	ids, total, err := falcon.WalkOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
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
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return nil, 0, err
	}

	children, err := GetChildren(ctx, c, ids)
	if err != nil {
		return nil, 0, err
	}
	return children, total, nil
}

// GetChildren describes the given child CIDs with GetChildrenV2, in batches,
// and returns them in the order of ids. A CID the API client can't access,
// or that isn't a child CID, is left out of the result: the API answers
// HTTP 207 when a batch also has a known CID, and HTTP 404 when it has
// none. Callers compare the result with ids to name the missing CIDs. On
// success the result is never nil.
//
// The API answers HTTP 400 for the whole batch if any ID is not a
// well-formed CID, so callers should check the format first.
func GetChildren(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.DomainChildLink, error) {
	children, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: int(MaxListPage)}, func(ctx context.Context, batch []string) ([]*models.DomainChildLink, error) {
		params := msspapi.NewGetChildrenV2Params().WithContext(ctx)
		params.Body = &models.MsaspecIdsRequest{Ids: batch}

		ok, multi, err := c.Mssp.GetChildrenV2(params, readUnknownCIDs(batch))
		if errors.Is(err, errNoChildInBatch) {
			return nil, nil
		}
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
	return inOrder(children, ids), nil
}

// errNoChildInBatch is what readUnknownCIDs returns for a GetChildrenV2 404
// that only says the CIDs of the batch were not found.
var errNoChildInBatch = errors.New("no CID in the batch is a child CID")

// notFoundBody is the body of a GetChildrenV2 404.
type notFoundBody struct {
	Errors    []*models.MsaAPIError     `json:"errors"`
	Resources []*models.DomainChildLink `json:"resources"`
}

// readUnknownCIDs returns a GetChildrenV2 option that decodes an HTTP 404,
// which gofalcon has no reader for (crowdstrike/gofalcon#801). When the body
// has one or more errors, each a 404 for a CID of batch, and no resources,
// every CID of the batch is unknown and the call fails with
// errNoChildInBatch. Any other 404, such as one for a wrong path, stays the
// *runtime.APIError that gofalcon returns. Other status codes are read as
// gofalcon reads them.
func readUnknownCIDs(batch []string) msspapi.ClientOption {
	return func(op *runtime.ClientOperation) {
		orig := op.Reader
		op.Reader = runtime.ClientResponseReaderFunc(func(resp runtime.ClientResponse, cons runtime.Consumer) (any, error) {
			if resp.Code() != http.StatusNotFound {
				return orig.ReadResponse(resp, cons)
			}
			var body notFoundBody
			if err := cons.Consume(resp.Body(), &body); err == nil && onlyUnknownCIDs(body, batch) {
				return nil, errNoChildInBatch
			}
			return nil, runtime.NewAPIError("[POST /mssp/entities/children/GET/v2] getChildrenV2", resp, resp.Code())
		})
	}
}

// onlyUnknownCIDs reports whether body says only that CIDs of batch were not
// found.
func onlyUnknownCIDs(body notFoundBody, batch []string) bool {
	if len(body.Errors) == 0 || len(body.Resources) > 0 {
		return false
	}
	for _, e := range body.Errors {
		if e == nil || falcon.Deref(e.Code) != http.StatusNotFound ||
			!slices.ContainsFunc(batch, func(id string) bool { return strings.EqualFold(id, e.ID) }) {
			return false
		}
	}
	return true
}

// inOrder returns children sorted by the position of their CID in ids, as
// GetChildrenV2 may return a batch in any order. A child whose CID is not in
// ids goes last, in the order it came. The result is never nil.
func inOrder(children []*models.DomainChildLink, ids []string) []*models.DomainChildLink {
	pos := make(map[string]int, len(ids))
	for i, id := range ids {
		if _, seen := pos[strings.ToLower(id)]; !seen {
			pos[strings.ToLower(id)] = i
		}
	}
	index := func(c *models.DomainChildLink) int {
		if c != nil {
			if i, ok := pos[strings.ToLower(falcon.Deref(c.ChildCid))]; ok {
				return i
			}
		}
		return len(ids)
	}
	out := slices.Clone(children)
	if out == nil {
		out = []*models.DomainChildLink{}
	}
	slices.SortStableFunc(out, func(a, b *models.DomainChildLink) int { return index(a) - index(b) })
	return out
}
