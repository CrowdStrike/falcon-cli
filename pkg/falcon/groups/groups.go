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
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// maxListLimit is the page size List uses with All when Limit is not
	// positive or exceeds it. The API documents no maximum page size.
	maxListLimit = int64(100)
	// valuesPageLimit is the page size DistinctValues requests.
	valuesPageLimit = 200
)

// ValueFields are the cloud group fields DistinctValues supports: the ones
// that have meaningful distinct string values.
var ValueFields = []string{"environment", "business_unit", "business_impact", "owner"}

// ListParams selects the cloud groups List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Limit is the page size. With All, 0 means the default maximum.
	Limit int64
	// Offset is the first result to fetch. It is not sent when 0.
	Offset int64
	// All fetches every page from Offset onwards instead of a single page.
	All bool
}

// List returns the cloud groups matching p, in API order. It never returns a
// nil slice on success.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams) ([]*models.AssetgroupmanagerV1CloudGroup, error) {
	// PageOffset follows the reported total, so a smaller server-side cap
	// than maxListLimit is still paged.
	req := falcon.PageRequest{Offset: p.Offset, Limit: p.Limit, MaxLimit: maxListLimit, All: p.All}
	groups, err := falcon.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]*models.AssetgroupmanagerV1CloudGroup, int64, error) {
		q := cloud_security.NewListCloudGroupsExternalParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = falcon.StringPtr(strconv.FormatInt(limit, 10))
		if offset > 0 {
			q.Offset = falcon.StringPtr(strconv.FormatInt(offset, 10))
		}
		resp, err := c.CloudSecurity.ListCloudGroupsExternal(q)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		var total int64
		if m := resp.Payload.Meta; m != nil && m.Pagination != nil {
			total = m.Pagination.Total
		}
		return resp.Payload.Resources, total, nil
	})
	if err != nil {
		if isUnmarshalError(err) {
			return nil, errors.New("ListCloudGroupsExternal: request rejected by the API\n" +
				"  Feature flag fcs-fga-cloud-groups-external-endpoints may be disabled for this CID,\n" +
				"  or the filter expression may be invalid.\n" +
				"  Also ensure your API client has the '" + string(falcon.ScopeCloudGroupsRead) + "' scope")
		}
		return nil, falcon.HandleAPIError(err, "ListCloudGroupsExternal")
	}
	if groups == nil {
		return []*models.AssetgroupmanagerV1CloudGroup{}, nil
	}
	return groups, nil
}

// Get returns the cloud groups with the given IDs.
func Get(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.AssetgroupmanagerV1CloudGroup, error) {
	q := cloud_security.NewListCloudGroupsByIDExternalParams().WithContext(ctx)
	q.Ids = ids

	resp, err := c.CloudSecurity.ListCloudGroupsByIDExternal(q)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "ListCloudGroupsByIDExternal")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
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

// Update updates a cloud group and returns the IDs the API reports for it.
func Update(ctx context.Context, c *client.CrowdStrikeAPISpecification, p UpdateParams) ([]string, error) {
	q := cloud_security.NewUpdateCloudGroupExternalParams().WithContext(ctx)
	q.Group = &models.AssetgroupmanagerV1UpdateCloudGroupMessage{
		ID:           p.ID,
		Name:         p.Name,
		Description:  p.Description,
		Environment:  p.Environment,
		BusinessUnit: p.BusinessUnit,
	}

	resp, err := c.CloudSecurity.UpdateCloudGroupExternal(q)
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

// DistinctValues pages through every cloud group and returns the distinct
// non-empty values of field, one of ValueFields, sorted. For "owner" it uses
// each group's first owner. It returns an empty slice when no group has a
// value.
func DistinctValues(ctx context.Context, c *client.CrowdStrikeAPISpecification, field string) ([]string, error) {
	seen := map[string]struct{}{}
	pageOffset := 0

	for {
		q := cloud_security.NewListCloudGroupsExternalParams().WithContext(ctx)
		q.Limit = falcon.StringPtr(fmt.Sprintf("%d", valuesPageLimit))
		if pageOffset > 0 {
			q.Offset = falcon.StringPtr(fmt.Sprintf("%d", pageOffset))
		}

		resp, err := c.CloudSecurity.ListCloudGroupsExternal(q)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "ListCloudGroupsExternal")
		}
		if resp.Payload == nil {
			break
		}

		for _, g := range resp.Payload.Resources {
			if v := fieldValue(g, field); v != "" {
				seen[v] = struct{}{}
			}
		}

		if len(resp.Payload.Resources) < valuesPageLimit {
			break
		}
		pageOffset += len(resp.Payload.Resources)
	}

	values := make([]string, 0, len(seen))
	for v := range seen {
		values = append(values, v)
	}
	sort.Strings(values)
	return values, nil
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
