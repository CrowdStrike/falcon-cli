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

// Package groups calls the Falcon Cloud Security asset (cloud) groups APIs.
package groups

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
)

const (
	// MaxPage is the largest page the combined cloud groups endpoint
	// returns. The docs give 1-100; live, it lowers a larger limit to 100
	// without an error.
	MaxPage = int64(100)
)

// GroupByFields are the cloud group fields Aggregate counts by.
var GroupByFields = []string{"environment", "business_unit", "business_impact", "owner"}

// Environments are the environment values of a cloud group, from the enum in
// the API spec.
var Environments = []string{"dev", "test", "stage", "prod"}

// ListParams selects the cloud groups List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Limit is the number of groups to return. List fetches as many pages as
	// that takes. Values below 1 mean one full page. All overrides it.
	Limit int64
	// All returns every match.
	All bool
}

// List returns the cloud groups matching p, in API order, and the number of
// matches. onPage, when not nil, is called after every page with the results
// fetched so far and the total; an error from it stops the walk and List
// returns it unchanged. On success the result is never nil.
//
// The endpoint has no known depth window: live, it accepts any offset.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) ([]*models.AssetgroupmanagerV1CloudGroup, int64, error) {
	req := falcon.WalkRequest{Want: falcon.Want(p.Limit, p.All, MaxPage), MaxPage: MaxPage, OnPage: onPage}
	return falcon.WalkOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]*models.AssetgroupmanagerV1CloudGroup, int64, error) {
		q := cloud_security.NewListCloudGroupsExternalParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = falcon.StringPtr(strconv.FormatInt(limit, 10))
		if offset > 0 {
			q.Offset = falcon.StringPtr(strconv.FormatInt(offset, 10))
		}
		resp, err := c.CloudSecurity.ListCloudGroupsExternal(q)
		if err != nil {
			return nil, 0, listError(err)
		}
		if resp.Payload == nil {
			return nil, 0, nil
		}
		var total int64
		if m := resp.Payload.Meta; m != nil && m.Pagination != nil {
			total = m.Pagination.Total
		}
		return resp.Payload.Resources, total, nil
	})
}

// listError is the error for the user from ListCloudGroupsExternal.
func listError(err error) error {
	if isUnmarshalError(err) {
		return errors.New("ListCloudGroupsExternal: request rejected by the API\n" +
			"  Feature flag fcs-fga-cloud-groups-external-endpoints may be disabled for this CID,\n" +
			"  or the filter expression may be invalid.\n" +
			"  Also ensure your API client has the '" + string(falcon.ScopeCloudGroupsRead) + "' scope")
	}
	return falcon.HandleAPIError(err, "ListCloudGroupsExternal")
}

// Get returns the cloud groups with the given IDs, in batches of
// falcon.MaxIDsPerRequest. An ID that matches no group is left out.
func Get(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.AssetgroupmanagerV1CloudGroup, error) {
	return falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.AssetgroupmanagerV1CloudGroup, error) {
		q := cloud_security.NewListCloudGroupsByIDExternalParams().WithContext(ctx)
		q.Ids = batch
		resp, err := c.CloudSecurity.ListCloudGroupsByIDExternal(q)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "ListCloudGroupsByIDExternal")
		}
		if resp.Payload == nil {
			return nil, nil
		}
		return resp.Payload.Resources, nil
	})
}

// CreateParams describes the cloud group Create makes.
type CreateParams struct {
	// Name is the group name.
	Name string
	// Description is the group description. It is always sent, even when
	// empty.
	Description string
	// Environment is the environment label. It is not sent when empty.
	Environment string
	// BusinessUnit is the business unit label. It is not sent when empty.
	BusinessUnit string
}

// Create creates a cloud group and returns the IDs the API reports for it.
func Create(ctx context.Context, c *client.CrowdStrikeAPISpecification, p CreateParams) ([]string, error) {
	q := cloud_security.NewCreateCloudGroupExternalParams().WithContext(ctx)
	q.Body = &models.AssetgroupmanagerV1CreateCloudGroupRequest{
		Name:         &p.Name,
		Description:  &p.Description,
		Environment:  falcon.StringPtr(p.Environment),
		BusinessUnit: falcon.StringPtr(p.BusinessUnit),
	}

	resp, err := c.CloudSecurity.CreateCloudGroupExternal(q)
	if err != nil {
		// The assetgroupmanager error model has Code as string but the API
		// returns it as int — unmarshal fails before we see the HTTP status.
		// This most often means the fcs-fga-cloud-groups-external-endpoints
		// feature flag is disabled for this CID (fails with PermissionDenied).
		if isUnmarshalError(err) {
			return nil, errors.New("CreateCloudGroupExternal: request rejected by the API\n" +
				"  The /cloud-security/entities/cloud-groups/v1 endpoint is gated by\n" +
				"  feature flag fcs-fga-cloud-groups-external-endpoints (off by default).\n" +
				"  Contact your Falcon admin to enable it for this CID.\n" +
				"  Also ensure your API client has the '" + string(falcon.ScopeCloudGroupsWrite) + "' scope")
		}
		return nil, falcon.HandleAPIError(err, "CreateCloudGroupExternal")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// UpdateParams describes the changes Update makes to a cloud group.
type UpdateParams struct {
	// ID is the group to update.
	ID string
	// Name is the new name. It is not sent when empty.
	Name string
	// Description is the new description. It is not sent when nil.
	Description *string
	// Environment is the new environment. It is not sent when nil.
	Environment *string
	// BusinessUnit is the new business unit. It is not sent when nil.
	BusinessUnit *string
}

// updateBody is the update request without owners. The gofalcon model has no
// omitempty on owners, so it sends "owners": null on every update, and the
// spec says an empty list removes every owner.
type updateBody struct {
	*models.AssetgroupmanagerV1UpdateCloudGroupMessage
	Owners []string `json:"owners,omitempty"`
}

type updateParams struct {
	body updateBody
}

func (p *updateParams) WriteToRequest(r runtime.ClientRequest, _ strfmt.Registry) error {
	return r.SetBodyParam(p.body)
}

// Update updates a cloud group and returns the IDs the API reports for it.
// It sends only the fields that are set, and never the owners.
func Update(ctx context.Context, c *client.CrowdStrikeAPISpecification, p UpdateParams) ([]string, error) {
	q := cloud_security.NewUpdateCloudGroupExternalParams().WithContext(ctx)
	body := updateBody{AssetgroupmanagerV1UpdateCloudGroupMessage: &models.AssetgroupmanagerV1UpdateCloudGroupMessage{
		ID:           p.ID,
		Name:         p.Name,
		Description:  p.Description,
		Environment:  p.Environment,
		BusinessUnit: p.BusinessUnit,
	}}

	resp, err := c.CloudSecurity.UpdateCloudGroupExternal(q, func(op *runtime.ClientOperation) {
		op.Params = &updateParams{body: body}
	})
	if err != nil {
		if isUnmarshalError(err) {
			return nil, errors.New("UpdateCloudGroupExternal: request rejected by the API\n" +
				"  Feature flag fcs-fga-cloud-groups-external-endpoints may be disabled for this CID.\n" +
				"  Also ensure your API client has the '" + string(falcon.ScopeCloudGroupsWrite) + "' scope")
		}
		return nil, falcon.HandleAPIError(err, "UpdateCloudGroupExternal")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// Delete deletes the cloud groups with the given IDs.
func Delete(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) error {
	q := cloud_security.NewDeleteCloudGroupsExternalParams().WithContext(ctx)
	q.Ids = ids

	if _, err := c.CloudSecurity.DeleteCloudGroupsExternal(q); err != nil {
		return falcon.HandleAPIError(err, "DeleteCloudGroupsExternal")
	}
	return nil
}

// Bucket is one value of a field and the number of cloud groups that have
// it.
type Bucket struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// Aggregate pages through every cloud group and counts the groups for each
// non-empty value of field, one of GroupByFields. For "owner" it uses each
// group's first owner. The API has no aggregate endpoint, so the CLI counts.
// The buckets are sorted by count, the most first, then by value. It returns
// an empty slice when no group has a value.
func Aggregate(ctx context.Context, c *client.CrowdStrikeAPISpecification, field string) ([]Bucket, error) {
	all, _, err := List(ctx, c, ListParams{All: true}, nil)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, g := range all {
		if v := fieldValue(g, field); v != "" {
			counts[v]++
		}
	}
	buckets := make([]Bucket, 0, len(counts))
	for v, n := range counts {
		buckets = append(buckets, Bucket{Value: v, Count: n})
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].Count != buckets[j].Count {
			return buckets[i].Count > buckets[j].Count
		}
		return buckets[i].Value < buckets[j].Value
	})
	return buckets, nil
}

func fieldValue(g *models.AssetgroupmanagerV1CloudGroup, field string) string {
	switch field {
	case "environment":
		return g.Environment
	case "business_unit":
		return g.BusinessUnit
	case "business_impact":
		return g.BusinessImpact
	case "owner":
		if len(g.Owners) > 0 {
			return g.Owners[0]
		}
	}
	return ""
}

// isUnmarshalError reports whether err is the decode failure the
// assetgroupmanager error model causes: its Code is a string but the API
// returns an int, so decoding fails before the HTTP status is seen.
func isUnmarshalError(err error) bool {
	return strings.Contains(err.Error(), "cannot unmarshal")
}
