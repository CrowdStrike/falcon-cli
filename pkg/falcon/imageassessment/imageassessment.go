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

// Package imageassessment calls the Falcon container image assessment
// policies APIs.
package imageassessment

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/image_assessment_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
)

// List returns every image assessment policy.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification) ([]*models.ModelsAPIPolicyEntity, error) {
	params := image_assessment_policies.NewReadPoliciesParams().WithContext(ctx)
	resp, err := c.ImageAssessmentPolicies.ReadPolicies(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "ReadPolicies")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// CreateParams describes the image assessment policy Create creates.
type CreateParams struct {
	// Name is the policy name.
	Name string
	// Description is the policy description. Empty omits it.
	Description string
}

// Create creates an image assessment policy and returns the policies the API
// reports as created.
func Create(ctx context.Context, c *client.CrowdStrikeAPISpecification, p CreateParams) ([]*models.ModelsAPIPolicyEntity, error) {
	params := image_assessment_policies.NewCreatePoliciesParams().WithContext(ctx)
	params.Body = &models.ModelsCreatePolicyRequest{
		Name:        &p.Name,
		Description: p.Description,
	}

	resp, err := c.ImageAssessmentPolicies.CreatePolicies(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "CreatePolicies")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// UpdateParams describes the change Update makes. A nil field is not sent.
type UpdateParams struct {
	// ID is the UUID of the policy to update.
	ID string
	// Name is the new policy name.
	Name *string
	// Description is the new policy description.
	Description *string
	// Enabled sets whether the policy is enabled.
	Enabled *bool
}

// updateBody is the UpdatePolicies request with only the fields that are
// set. The gofalcon model, ModelsPatchPolicyRequest, has no omitempty, so it
// sends a field that isn't set as null.
type updateBody struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	IsEnabled   *bool   `json:"is_enabled,omitempty"`
}

type updateParams struct {
	id   string
	body updateBody
}

func (p *updateParams) WriteToRequest(r runtime.ClientRequest, _ strfmt.Registry) error {
	if err := r.SetQueryParam("id", p.id); err != nil {
		return err
	}
	return r.SetBodyParam(p.body)
}

// Update updates an image assessment policy and returns the policies the API
// reports as updated. It sends only the fields that are set.
func Update(ctx context.Context, c *client.CrowdStrikeAPISpecification, p UpdateParams) ([]*models.ModelsAPIPolicyEntity, error) {
	params := image_assessment_policies.NewUpdatePoliciesParams().WithContext(ctx)
	body := updateBody{Name: p.Name, Description: p.Description, IsEnabled: p.Enabled}
	resp, err := c.ImageAssessmentPolicies.UpdatePolicies(params, func(op *runtime.ClientOperation) {
		op.Params = &updateParams{id: p.ID, body: body}
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "UpdatePolicies")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// Delete deletes the image assessment policy with the given UUID.
func Delete(ctx context.Context, c *client.CrowdStrikeAPISpecification, id string) error {
	params := image_assessment_policies.NewDeletePolicyParams().WithContext(ctx)
	params.ID = id
	if _, err := c.ImageAssessmentPolicies.DeletePolicy(params); err != nil {
		return falcon.HandleAPIError(err, "DeletePolicy")
	}
	return nil
}
