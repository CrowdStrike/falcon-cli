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
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/container_detections"
	"github.com/crowdstrike/gofalcon/falcon/client/container_images"
	"github.com/crowdstrike/gofalcon/falcon/client/kubernetes_protection"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// maxOffset is the deepest offset+limit the container security combined
	// endpoints accept.
	maxOffset = 10000
	// maxClusterLimit and maxContainerLimit are the largest pages the
	// cluster and container combined endpoints return.
	maxClusterLimit   = 200
	maxContainerLimit = 200
	// maxImageLimit and maxDetectionLimit are the largest pages the image
	// and detection combined endpoints return.
	maxImageLimit     = 100
	maxDetectionLimit = 100
)

// ListParams selects the resources a List function returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Limit is the page size. With All, 0 means the API maximum.
	Limit int64
	// Offset is the first result to fetch.
	Offset int64
	// All fetches every page from Offset onwards instead of a single one.
	All bool
	// MaxResults, when positive, stops an All walk at this many results.
	MaxResults int64
}

// DetectionsListParams selects the container detections ListDetections
// returns.
type DetectionsListParams struct {
	ListParams
	// Sort is an FQL sort expression.
	Sort string
}

// list pages through a combined endpoint. With All, paging stops at
// p.MaxResults or at maxOffset: the results so far are returned with an
// error wrapping falcon.ErrMaxResults or falcon.ErrMaxOffset, which is not
// passed through falcon.HandleAPIError.
func list[T any](ctx context.Context, p ListParams, maxLimit int64, operation string, fetch falcon.OffsetPageFunc[T]) ([]T, error) {
	req := falcon.PageRequest{Offset: p.Offset, Limit: p.Limit, MaxLimit: maxLimit, MaxOffset: maxOffset, MaxResults: p.MaxResults, All: p.All}
	items, err := falcon.PageOffset(ctx, req, fetch)
	if err != nil && !errors.Is(err, falcon.ErrMaxOffset) && !errors.Is(err, falcon.ErrMaxResults) {
		return nil, falcon.HandleAPIError(err, operation)
	}
	return items, err
}

// ListClusters returns the Kubernetes clusters matching p. With p.All it may
// return partial results together with an error wrapping falcon.ErrMaxOffset
// or falcon.ErrMaxResults.
func ListClusters(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams) ([]*models.ModelsCluster, error) {
	return list(ctx, p, maxClusterLimit, "ClusterCombined", func(ctx context.Context, offset, limit int64) ([]*models.ModelsCluster, int64, error) {
		q := kubernetes_protection.NewClusterCombinedParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = &limit
		if offset > 0 {
			q.Offset = &offset
		}
		resp, err := c.KubernetesProtection.ClusterCombined(q)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}

// ListContainers returns the Kubernetes containers matching p. With p.All it
// may return partial results together with an error wrapping
// falcon.ErrMaxOffset or falcon.ErrMaxResults.
func ListContainers(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams) ([]*models.ModelsContainer, error) {
	return list(ctx, p, maxContainerLimit, "ContainerCombined", func(ctx context.Context, offset, limit int64) ([]*models.ModelsContainer, int64, error) {
		q := kubernetes_protection.NewContainerCombinedParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = &limit
		if offset > 0 {
			q.Offset = &offset
		}
		resp, err := c.KubernetesProtection.ContainerCombined(q)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}

// ListImages returns the container images matching p. With p.All it may
// return partial results together with an error wrapping falcon.ErrMaxOffset
// or falcon.ErrMaxResults.
func ListImages(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams) ([]*models.ModelsAPICustomerAndImage, error) {
	return list(ctx, p, maxImageLimit, "CombinedImageDetail", func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPICustomerAndImage, int64, error) {
		q := container_images.NewCombinedImageDetailParams().WithContext(ctx)
		q.Filter = falcon.StringPtr(p.Filter)
		q.Limit = &limit
		if offset > 0 {
			q.Offset = &offset
		}
		resp, err := c.ContainerImages.CombinedImageDetail(q)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}

// ListDetections returns the container detections matching p. With p.All it
// may return partial results together with an error wrapping
// falcon.ErrMaxOffset or falcon.ErrMaxResults.
func ListDetections(ctx context.Context, c *client.CrowdStrikeAPISpecification, p DetectionsListParams) ([]*models.ModelsAPICombinedDetections, error) {
	return list(ctx, p.ListParams, maxDetectionLimit, "list container detections", func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPICombinedDetections, int64, error) {
		q := container_detections.NewReadCombinedDetectionsParams().WithContext(ctx)
		q.Limit = &limit
		q.Offset = &offset
		q.Filter = falcon.StringPtr(p.Filter)
		q.Sort = falcon.StringPtr(p.Sort)
		resp, err := c.ContainerDetections.ReadCombinedDetections(q)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
}
