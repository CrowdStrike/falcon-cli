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
)

// List returns every image assessment policy.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification) ([]*models.ModelsAPIPolicyEntity, error) {
	params := image_assessment_policies.NewReadPoliciesParams().WithContext(ctx)
	resp, err := c.ImageAssessmentPolicies.ReadPolicies(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "list image assessment policies")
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
		return nil, falcon.HandleAPIError(err, "create image assessment policy")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// UpdateParams describes the change Update makes. The API model always sends
// name, description and is_enabled, so a nil field is sent as JSON null.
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

// Update updates an image assessment policy and returns the policies the API
// reports as updated.
func Update(ctx context.Context, c *client.CrowdStrikeAPISpecification, p UpdateParams) ([]*models.ModelsAPIPolicyEntity, error) {
	params := image_assessment_policies.NewUpdatePoliciesParams().WithContext(ctx)
	params.ID = p.ID
	params.Body = &models.ModelsPatchPolicyRequest{
		Name:        p.Name,
		Description: p.Description,
		IsEnabled:   p.Enabled,
	}

	resp, err := c.ImageAssessmentPolicies.UpdatePolicies(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "update image assessment policy")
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
		return falcon.HandleAPIError(err, "delete image assessment policy")
	}
	return nil
}
