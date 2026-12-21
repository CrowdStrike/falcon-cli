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

// Package hosts calls the Falcon host (device) APIs.
package hosts

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	gofalcon "github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	hostsapi "github.com/crowdstrike/gofalcon/falcon/client/hosts"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// MaxListLimit is the largest page GET /devices/combined/devices/v1
	// returns in one request.
	MaxListLimit = int64(10000)
	// maxDetailIDs is the per-request ID ceiling for
	// POST /devices/entities/devices/v2.
	maxDetailIDs = 5000
	// MaxActionIDs is the largest number of IDs PerformAction accepts, the
	// per-request ceiling for POST /devices/entities/devices-actions/v2.
	MaxActionIDs = 100
)

// Device actions accepted by PerformAction.
const (
	ActionContain         = "contain"
	ActionLiftContainment = "lift_containment"
)

// ListParams selects the hosts List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression (e.g. "hostname.asc").
	Sort string
	// Limit is the number of hosts to return. List fetches as many pages as
	// that takes, and asks each page for no more than it still needs. Values
	// below 1 mean MaxListLimit. All overrides it.
	Limit int64
	// All returns every matching host.
	All bool
	// Fields is a comma-separated list of device fields to return (e.g.
	// "device_id,hostname"). When empty, full device records are returned.
	Fields string
}

// ListResult is the outcome of a List call.
type ListResult struct {
	// Devices is the device records. It is never nil.
	Devices []*models.DeviceapiDeviceSwagger
	// Total is the number of hosts that match the filter.
	Total int64
}

// List returns the hosts matching p. The endpoint returns full device
// records, so no separate entities request is made. It follows the API's
// page token itself, at once, so the token's two-minute expiry does not
// matter. onPage, when not nil, is called after every page with the hosts
// fetched so far and the total; an error from it stops the walk and List
// returns it unchanged.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) (ListResult, error) {
	want := p.Limit
	if want < 1 {
		want = MaxListLimit
	}
	if p.All {
		want = 0
	}

	res := ListResult{Devices: []*models.DeviceapiDeviceSwagger{}}
	for offset := ""; ; {
		if err := ctx.Err(); err != nil {
			return ListResult{}, err
		}
		pageLimit := MaxListLimit
		if want > 0 {
			pageLimit = min(pageLimit, want-int64(len(res.Devices)))
		}
		params := hostsapi.NewCombinedDevicesByFilterParams().WithContext(ctx)
		params.Limit = &pageLimit
		params.Filter = falcon.StringPtr(p.Filter)
		params.Sort = falcon.StringPtr(p.Sort)
		params.Offset = falcon.StringPtr(offset)
		params.Fields = falcon.StringPtr(p.Fields)

		resp, err := c.Hosts.CombinedDevicesByFilter(params)
		if err != nil {
			return ListResult{}, falcon.HandleAPIError(err, "CombinedDevicesByFilter")
		}
		if resp.Payload == nil {
			return res, nil
		}
		res.Devices = append(res.Devices, resp.Payload.Resources...)
		offset = ""
		if meta := resp.Payload.Meta; meta != nil && meta.Pagination != nil {
			offset = meta.Pagination.Next
			res.Total = falcon.Deref(meta.Pagination.Total)
		}
		if onPage != nil {
			if err := onPage(int64(len(res.Devices)), res.Total); err != nil {
				return ListResult{}, err
			}
		}
		if offset == "" || len(resp.Payload.Resources) == 0 || (want > 0 && int64(len(res.Devices)) >= want) {
			return res, nil
		}
	}
}

// QueryIDs returns the first page of device IDs that match filter, at most
// limit of them, and the total number of hosts that match. It fails if the
// response body carries errors.
func QueryIDs(ctx context.Context, c *client.CrowdStrikeAPISpecification, filter string, limit int64) ([]string, int64, error) {
	params := hostsapi.NewQueryDevicesByFilterParams().WithContext(ctx)
	params.Filter = falcon.StringPtr(filter)
	params.Limit = &limit

	resp, err := c.Hosts.QueryDevicesByFilter(params)
	if err != nil {
		return nil, 0, falcon.HandleAPIError(err, "QueryDevicesByFilter")
	}
	if resp.Payload == nil {
		return []string{}, 0, nil
	}
	if err := gofalcon.AssertNoError(resp.Payload.Errors); err != nil {
		return nil, 0, fmt.Errorf("query hosts: %w", err)
	}

	ids := resp.Payload.Resources
	if ids == nil {
		ids = []string{}
	}
	total := int64(len(ids))
	if m := resp.Payload.Meta; m != nil && m.Pagination != nil && m.Pagination.Total != nil {
		total = *m.Pagination.Total
	}
	return ids, total, nil
}

// Get returns the device records for ids, requesting at most 5,000 IDs at a
// time. IDs that do not exist are left out of the result, which is never nil.
//
// The API answers HTTP 400 or 404 when any requested ID has no host record, but
// still returns the hosts it found. Get keeps those and drops the unknown IDs;
// a 400 or 404 for any other reason is returned as an error.
func Get(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.DeviceapiDeviceSwagger, error) {
	devices := make([]*models.DeviceapiDeviceSwagger, 0, len(ids))
	for chunk := range slices.Chunk(ids, maxDetailIDs) {
		params := hostsapi.NewPostDeviceDetailsV2Params().WithContext(ctx)
		params.Body = &models.MsaIdsRequest{Ids: chunk}

		resp, err := c.Hosts.PostDeviceDetailsV2(params, withDetailsReader)
		var detailsErr *detailsError
		switch {
		case errors.As(err, &detailsErr) && detailsErr.onlyUnknownIDs():
			devices = append(devices, detailsErr.Payload.Resources...)
		case err != nil:
			return nil, falcon.HandleAPIError(err, "PostDeviceDetailsV2")
		case resp.Payload != nil:
			devices = append(devices, resp.Payload.Resources...)
		}
	}
	return devices, nil
}

// ListAll returns every host matching filter, paging with the largest page
// size the endpoint allows. The result is never nil on success.
func ListAll(ctx context.Context, c *client.CrowdStrikeAPISpecification, filter string) ([]*models.DeviceapiDeviceSwagger, error) {
	devices, err := falcon.PageToken(ctx, MaxListLimit, func(ctx context.Context, token string, limit int64) ([]*models.DeviceapiDeviceSwagger, string, error) {
		params := hostsapi.NewCombinedDevicesByFilterParams().WithContext(ctx)
		params.Filter = falcon.StringPtr(filter)
		params.Limit = &limit
		params.Offset = falcon.StringPtr(token)

		resp, err := c.Hosts.CombinedDevicesByFilter(params)
		if err != nil || resp.Payload == nil {
			return nil, "", err
		}
		var next string
		if meta := resp.Payload.Meta; meta != nil && meta.Pagination != nil {
			next = meta.Pagination.Next
		}
		return resp.Payload.Resources, next, nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "CombinedDevicesByFilter")
	}
	return devices, nil
}

// PerformAction runs action (ActionContain or ActionLiftContainment) on up to
// MaxActionIDs hosts. The API reports per-host outcomes in the returned
// payload. When the call fails, the payload is still returned if the API
// included one (HTTP 400, 409 and 500), so callers can tell which hosts were
// affected; failures with no per-host payload (401, 403, 429, network) return
// a nil payload.
func PerformAction(ctx context.Context, c *client.CrowdStrikeAPISpecification, action string, ids []string) (*models.MsaReplyAffectedEntities, error) {
	params := hostsapi.NewPerformActionV2Params().WithContext(ctx)
	params.ActionName = action
	params.Body = &models.MsaEntityActionRequestV2{Ids: ids}

	resp, err := c.Hosts.PerformActionV2(params)
	if err != nil {
		return affectedPayload(err), falcon.HandleAPIError(err, "PerformActionV2")
	}
	return resp.Payload, nil
}

// affectedPayload extracts the per-host payload carried by the typed
// PerformActionV2 400, 409 and 500 responses. Other errors carry none.
func affectedPayload(err error) *models.MsaReplyAffectedEntities {
	var withPayload interface {
		GetPayload() *models.MsaReplyAffectedEntities
	}
	if errors.As(err, &withPayload) {
		return withPayload.GetPayload()
	}
	return nil
}
