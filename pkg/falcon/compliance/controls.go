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

package compliance

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// maxControlsQueryLimit is the largest page the compliance controls queries
// endpoint returns.
const maxControlsQueryLimit = int64(500)

// ListControlsParams selects the compliance controls ListControls returns.
type ListControlsParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression.
	Sort string
	// Limit is the page size. With All, 0 means the API maximum.
	Limit int64
	// Offset is the first result to fetch.
	Offset int64
	// All fetches every page from Offset onwards instead of a single one.
	All bool
}

// ListControls returns the compliance controls matching p, in API order. It
// returns a nil slice when the query matches no control IDs, and a non-nil
// slice otherwise.
func ListControls(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListControlsParams) ([]*models.ApimodelsControl, error) {
	req := falcon.PageRequest{Offset: p.Offset, Limit: p.Limit, MaxLimit: maxControlsQueryLimit, All: p.All}
	ids, err := falcon.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		q := cloud_policies.NewQueryComplianceControlsParams().WithContext(ctx)
		q.Limit = &limit
		q.Offset = &offset
		q.Filter = falcon.StringPtr(p.Filter)
		q.Sort = falcon.StringPtr(p.Sort)
		resp, err := c.CloudPolicies.QueryComplianceControls(q)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "query compliance controls")
	}
	if len(ids) == 0 {
		return nil, nil
	}

	resources, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.ApimodelsControl, error) {
		e := cloud_policies.NewGetComplianceControlsParams().WithContext(ctx)
		e.Ids = batch
		resp, err := c.CloudPolicies.GetComplianceControls(e)
		if err != nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "get compliance controls")
	}
	return resources, nil
}

// GetControls returns the compliance controls with the given IDs in a single
// request. It returns nil when the API returns no payload.
func GetControls(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.ApimodelsControl, error) {
	params := cloud_policies.NewGetComplianceControlsParams().WithContext(ctx)
	params.Ids = ids
	resp, err := c.CloudPolicies.GetComplianceControls(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "get compliance controls")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// CreateControlParams describes the compliance control CreateControl creates.
// Every field is sent, including empty ones.
type CreateControlParams struct {
	// Name is the control name.
	Name string
	// Description is the control description.
	Description string
	// FrameworkID is the UUID of the framework the control belongs to.
	FrameworkID string
	// SectionName is the framework section the control belongs to.
	SectionName string
}

// CreateControl creates a compliance control and returns it, or nil when the
// API returns no resource.
func CreateControl(ctx context.Context, c *client.CrowdStrikeAPISpecification, p CreateControlParams) (*models.ApimodelsControl, error) {
	params := cloud_policies.NewCreateComplianceControlParams().WithContext(ctx)
	params.Body = &models.CommonCreateComplianceControlRequest{
		Name:        &p.Name,
		Description: &p.Description,
		FrameworkID: &p.FrameworkID,
		SectionName: &p.SectionName,
	}
	resp, err := c.CloudPolicies.CreateComplianceControl(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "create compliance control")
	}
	if resp.Payload == nil || len(resp.Payload.Resources) == 0 {
		return nil, nil
	}
	return resp.Payload.Resources[0], nil
}

// DeleteControls deletes the compliance controls with the given IDs.
func DeleteControls(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) error {
	params := cloud_policies.NewDeleteComplianceControlParams().WithContext(ctx)
	params.Ids = ids
	if _, err := c.CloudPolicies.DeleteComplianceControl(params); err != nil {
		return falcon.HandleAPIError(err, "delete compliance controls")
	}
	return nil
}
