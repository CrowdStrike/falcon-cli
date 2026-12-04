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

// Package doctor probes Falcon Cloud Security API endpoints to report which
// ones the current API client can reach.
package doctor

import (
	"context"
	"errors"

	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_policies"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_assets"
	"github.com/crowdstrike/gofalcon/falcon/client/container_images"
	"github.com/crowdstrike/gofalcon/falcon/client/container_vulnerabilities"
	"github.com/crowdstrike/gofalcon/falcon/client/cspg_iacapi"
	"github.com/crowdstrike/gofalcon/falcon/client/kubernetes_protection"
	"github.com/go-openapi/runtime"
)

// Status is the outcome of a single probe.
type Status string

const (
	// StatusOK means the endpoint answered successfully.
	StatusOK Status = "ok"
	// StatusAccessDenied means the endpoint returned HTTP 403.
	StatusAccessDenied Status = "access_denied"
	// StatusNotProvisioned means the endpoint returned HTTP 404.
	StatusNotProvisioned Status = "not_provisioned"
	// StatusError means the probe failed for any other reason.
	StatusError Status = "error"
)

// Operation names of the probed endpoints, in the order Check runs them.
const (
	OpCloudSecurityAssetsQueries  = "CloudSecurityAssetsQueries"
	OpCombinedDetections          = "CombinedDetections"
	OpQuerySuppressionRules       = "QuerySuppressionRules"
	OpQueryComplianceFrameworks   = "QueryComplianceFrameworks"
	OpClusterCombined             = "ClusterCombined"
	OpCombinedImageDetail         = "CombinedImageDetail"
	OpReadCombinedVulnerabilities = "ReadCombinedVulnerabilities"
)

// Result is the outcome of probing one endpoint.
type Result struct {
	// Operation is the gofalcon operation name of the probed endpoint.
	Operation string
	// Status is the probe outcome.
	Status Status
}

// Check makes one lightweight read request (limit=1) to a representative
// endpoint per scope group and returns one Result per endpoint, in a fixed
// order. It never returns an error: failures are reported per Result.
func Check(ctx context.Context, c *client.CrowdStrikeAPISpecification) []Result {
	one := int64(1)
	probes := []struct {
		op  string
		run func() error
	}{
		{OpCloudSecurityAssetsQueries, func() error {
			p := cloud_security_assets.NewCloudSecurityAssetsQueriesParams().WithContext(ctx)
			p.Limit = &one
			_, err := c.CloudSecurityAssets.CloudSecurityAssetsQueries(p)
			return err
		}},
		{OpCombinedDetections, func() error {
			p := cspg_iacapi.NewCombinedDetectionsParams().WithContext(ctx)
			p.Limit = &one
			_, err := c.CspgIacapi.CombinedDetections(p)
			return err
		}},
		{OpQuerySuppressionRules, func() error {
			p := cloud_policies.NewQuerySuppressionRulesParams().WithContext(ctx)
			p.Limit = &one
			_, err := c.CloudPolicies.QuerySuppressionRules(p)
			return err
		}},
		{OpQueryComplianceFrameworks, func() error {
			p := cloud_policies.NewQueryComplianceFrameworksParams().WithContext(ctx)
			p.Limit = &one
			_, err := c.CloudPolicies.QueryComplianceFrameworks(p)
			return err
		}},
		{OpClusterCombined, func() error {
			p := kubernetes_protection.NewClusterCombinedParams().WithContext(ctx)
			p.Limit = &one
			_, err := c.KubernetesProtection.ClusterCombined(p)
			return err
		}},
		{OpCombinedImageDetail, func() error {
			p := container_images.NewCombinedImageDetailParams().WithContext(ctx)
			p.Limit = &one
			_, err := c.ContainerImages.CombinedImageDetail(p)
			return err
		}},
		{OpReadCombinedVulnerabilities, func() error {
			p := container_vulnerabilities.NewReadCombinedVulnerabilitiesParams().WithContext(ctx)
			p.Limit = &one
			_, err := c.ContainerVulnerabilities.ReadCombinedVulnerabilities(p)
			return err
		}},
	}

	results := make([]Result, 0, len(probes))
	for _, p := range probes {
		results = append(results, Result{Operation: p.op, Status: classify(p.run())})
	}
	return results
}

// classify maps a probe error to a Status.
func classify(err error) Status {
	if err == nil {
		return StatusOK
	}
	var apiErr *runtime.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case 403:
			return StatusAccessDenied
		case 404:
			return StatusNotProvisioned
		}
	}
	return StatusError
}
