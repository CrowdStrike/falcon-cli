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

// Package kubernetes calls the Falcon container security APIs for Kubernetes
// clusters, containers, container images and container detections.
package kubernetes

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/container_detections"
	"github.com/crowdstrike/gofalcon/falcon/client/container_images"
	"github.com/crowdstrike/gofalcon/falcon/client/kubernetes_protection"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// MaxDepth is the deepest offset+limit the container security combined
	// endpoints accept; past it they return HTTP 400.
	MaxDepth = int64(10000)
	// MaxClusterPage, MaxContainerPage, MaxImagePage and MaxDetectionPage are
	// the largest pages the combined endpoints return. The container endpoint
	// accepts up to 5000 live, but a page that large takes longer than the
	// 30-second request timeout on a large tenant.
	MaxClusterPage   = int64(200)
	MaxContainerPage = int64(200)
	MaxImagePage     = int64(100)
	MaxDetectionPage = int64(100)
)

// ListParams selects the resources a List function returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Limit is the number of results to return. The List functions fetch as
	// many pages as that takes. Values below 1 mean one full page. All
	// overrides it.
	Limit int64
	// All returns every match.
	All bool
}

// DetectionsListParams selects the container detections ListDetections
// returns.
type DetectionsListParams struct {
	ListParams
	// Sort is an FQL sort expression.
	Sort string
}

// OnPage is called after every page with the results fetched so far and the
// total the API reported. An error from it stops the walk and is returned
// unchanged.
type OnPage = func(fetched, total int64) error

// list walks a combined endpoint from offset 0 and returns the results with
// the total the API reported. A walk that needs more than MaxDepth results
// fails after the first page with a *falcon.DepthError; one that gets there
// only later returns the results so far with an error wrapping
// falcon.ErrMaxOffset. On success the result is never nil.
func list[T any](ctx context.Context, p ListParams, maxPage int64, onPage OnPage, fetch falcon.OffsetPageFunc[T]) ([]T, int64, error) {
	want := p.Limit
	if want < 1 {
		want = maxPage
	}
	if p.All {
		want = 0
	}
	return falcon.WalkOffset(ctx, falcon.WalkRequest{Want: want, MaxPage: maxPage, MaxDepth: MaxDepth, OnPage: onPage}, fetch)
}

// ListClusters returns the Kubernetes clusters matching p and the number of
// matches; see list for the errors.
func ListClusters(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage OnPage) ([]*models.ModelsCluster, int64, error) {
	return list(ctx, p, MaxClusterPage, onPage, func(ctx context.Context, offset, limit int64) ([]*models.ModelsCluster, int64, error) {
		q := kubernetes_protection.NewClusterCombinedParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = &limit
		if offset > 0 {
			q.Offset = &offset
		}
		resp, err := c.KubernetesProtection.ClusterCombined(q)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "ClusterCombined")
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}

// ListContainers returns the Kubernetes containers matching p and the number
// of matches; see list for the errors.
func ListContainers(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage OnPage) ([]*models.ModelsContainer, int64, error) {
	return list(ctx, p, MaxContainerPage, onPage, func(ctx context.Context, offset, limit int64) ([]*models.ModelsContainer, int64, error) {
		q := kubernetes_protection.NewContainerCombinedParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = &limit
		if offset > 0 {
			q.Offset = &offset
		}
		resp, err := c.KubernetesProtection.ContainerCombined(q)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "ContainerCombined")
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}

// ListImages returns the container images matching p and the number of
// matches; see list for the errors.
func ListImages(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage OnPage) ([]*models.ModelsAPICustomerAndImage, int64, error) {
	return list(ctx, p, MaxImagePage, onPage, func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPICustomerAndImage, int64, error) {
		q := container_images.NewCombinedImageDetailParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = &limit
		if offset > 0 {
			q.Offset = &offset
		}
		resp, err := c.ContainerImages.CombinedImageDetail(q)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "CombinedImageDetail")
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}

// ListDetections returns the container detections matching p. The total it
// returns is always 0: see below. A walk that gets to the depth window
// returns the results so far with an error wrapping falcon.ErrMaxOffset.
func ListDetections(ctx context.Context, c *client.CrowdStrikeAPISpecification, p DetectionsListParams, onPage OnPage) ([]*models.ModelsAPICombinedDetections, int64, error) {
	return list(ctx, p.ListParams, MaxDetectionPage, onPage, func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPICombinedDetections, int64, error) {
		q := container_detections.NewReadCombinedDetectionsParams().WithContext(ctx)
		q.Limit = &limit
		q.Offset = &offset
		q.Filter = falcon.StringPtr(p.Filter)
		q.Sort = falcon.StringPtr(p.Sort)
		resp, err := c.ContainerDetections.ReadCombinedDetections(q)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "list container detections")
		}
		// Live, meta.pagination.total on this endpoint is the size of the
		// page it returned, not the number of matches, so it is not passed
		// on: the walk then ends on a short page.
		return resp.Payload.Resources, 0, nil
	})
}
