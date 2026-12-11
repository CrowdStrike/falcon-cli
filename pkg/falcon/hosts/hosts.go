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
	"fmt"
	"slices"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	gofalcon "github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	hostsapi "github.com/crowdstrike/gofalcon/falcon/client/hosts"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// MaxListLimit is the largest Limit List accepts, the per-request ceiling
	// documented for GET /devices/combined/devices/v1.
	MaxListLimit = int64(10000)
	// maxDetailIDs is the per-request ID ceiling for
	// POST /devices/entities/devices/v2.
	maxDetailIDs = 5000
)

// ListParams selects the hosts List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression (e.g. "hostname.asc").
	Sort string
	// Limit is the page size.
	Limit int64
	// Offset is the opaque page token from a previous ListResult.Next. It is
	// not sent when empty.
	Offset string
	// Fields is a comma-separated list of device fields to return (e.g.
	// "device_id,hostname"). When empty, full device records are returned.
	Fields string
}

// ListResult is one page of hosts.
type ListResult struct {
	// Devices is the page of device records. It is never nil.
	Devices []*models.DeviceapiDeviceSwagger
	// Next is the token for the next page, or empty on the last page.
	Next string
	// Total is the number of hosts that match the filter.
	Total int64
}

// List returns one page of the hosts matching p. The endpoint returns full
// device records, so no separate entities request is made.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams) (ListResult, error) {
	params := hostsapi.NewCombinedDevicesByFilterParams().WithContext(ctx)
	params.Limit = &p.Limit
	params.Filter = falcon.StringPtr(p.Filter)
	params.Sort = falcon.StringPtr(p.Sort)
	params.Offset = falcon.StringPtr(p.Offset)
	params.Fields = falcon.StringPtr(p.Fields)

	resp, err := c.Hosts.CombinedDevicesByFilter(params)
	if err != nil {
		return ListResult{}, falcon.HandleAPIError(err, "CombinedDevicesByFilter")
	}

	res := ListResult{Devices: []*models.DeviceapiDeviceSwagger{}}
	if resp.Payload == nil {
		return res, nil
	}
	if resp.Payload.Resources != nil {
		res.Devices = resp.Payload.Resources
	}
	if meta := resp.Payload.Meta; meta != nil && meta.Pagination != nil {
		res.Next = meta.Pagination.Next
		res.Total = falcon.Deref(meta.Pagination.Total)
	}
	return res, nil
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
func Get(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.DeviceapiDeviceSwagger, error) {
	devices := make([]*models.DeviceapiDeviceSwagger, 0, len(ids))
	for chunk := range slices.Chunk(ids, maxDetailIDs) {
		params := hostsapi.NewPostDeviceDetailsV2Params().WithContext(ctx)
		params.Body = &models.MsaIdsRequest{Ids: chunk}

		resp, err := c.Hosts.PostDeviceDetailsV2(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "PostDeviceDetailsV2")
		}
		if resp.Payload != nil {
			devices = append(devices, resp.Payload.Resources...)
		}
	}
	return devices, nil
}
