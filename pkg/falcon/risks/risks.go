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

// Package risks calls the Falcon Cloud Security cloud risks APIs.
package risks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/runtime"
)

// maxListLimit is the largest page size List requests with All.
const maxListLimit = int64(1000)

// ListParams selects the cloud risks List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression.
	Sort string
	// Limit is the page size. With All, 0 means the API maximum.
	Limit int64
	// Offset is the first result to fetch.
	Offset int64
	// All fetches every page from Offset onwards instead of a single page.
	All bool
}

// CloudRisk is a cloud risk as the API returns it. It is the gofalcon model
// with two fields corrected: the spec declares remediation_plan and
// risk_summary as strings, but the API returns objects or null. The raw JSON
// is kept, so the values print as the API sent them, also if their shape
// changes.
type CloudRisk struct {
	models.RisksUnionCloudRisk
	// RemediationPlan shadows the string field of the embedded model. The
	// API sends an object with summary and steps.
	RemediationPlan json.RawMessage `json:"remediation_plan,omitempty"`
	// RiskSummary shadows the string field of the embedded model. The API
	// sends an object with narrative, severity_tone, risk_factors and
	// adversaries.
	RiskSummary json.RawMessage `json:"risk_summary,omitempty"`
}

// cloudRisksPage is the HTTP 200 body of CombinedCloudRisks.
type cloudRisksPage struct {
	Meta      *models.MsaMetaInfo `json:"meta"`
	Resources []*CloudRisk        `json:"resources"`
}

// cloudRisksReader decodes the HTTP 200 body into cloudRisksPage, because
// the generated model cannot decode remediation_plan and risk_summary. Every other status
// goes to the generated reader, which builds the typed API errors.
type cloudRisksReader struct {
	runtime.ClientResponseReader
	page *cloudRisksPage
}

// ReadResponse implements runtime.ClientResponseReader.
func (r *cloudRisksReader) ReadResponse(resp runtime.ClientResponse, consumer runtime.Consumer) (any, error) {
	if resp.Code() != http.StatusOK {
		return r.ClientResponseReader.ReadResponse(resp, consumer)
	}
	page := &cloudRisksPage{}
	if err := consumer.Consume(resp.Body(), page); err != nil {
		return nil, err
	}
	r.page = page
	// The generated method requires its own success type.
	return cloud_security.NewCombinedCloudRisksOK(), nil
}

// List returns the cloud risks matching p, in API order. With All the result
// is never nil on success.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams) ([]*CloudRisk, error) {
	req := falcon.PageRequest{Offset: p.Offset, Limit: p.Limit, MaxLimit: maxListLimit, All: p.All}
	resources, err := falcon.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]*CloudRisk, int64, error) {
		q := cloud_security.NewCombinedCloudRisksParams().WithContext(ctx)
		q.Limit = &limit
		q.Offset = &offset
		q.Filter = falcon.StringPtr(p.Filter)
		q.Sort = falcon.StringPtr(p.Sort)
		reader := &cloudRisksReader{}
		if _, err := c.CloudSecurity.CombinedCloudRisks(q, func(op *runtime.ClientOperation) {
			reader.ClientResponseReader = op.Reader
			op.Reader = reader
		}); err != nil || reader.page == nil {
			return nil, 0, err
		}
		return reader.page.Resources, falcon.MetaTotal(reader.page.Meta), nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "list cloud risks")
	}
	return resources, nil
}
