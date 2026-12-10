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

// Package maintenancetoken calls the Falcon sensor maintenance (uninstall)
// token API.
package maintenancetoken

import (
	"context"
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	gofalcon "github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/sensor_update_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// BulkDeviceID is the device ID the reveal API accepts in place of a host ID
// to return the CID-wide bulk maintenance token.
const BulkDeviceID = "MAINTENANCE"

// Reveal returns the maintenance token for one device ID, or the bulk token
// when deviceID is BulkDeviceID. Falcon records auditMessage in the audit log.
// Error messages name the device but never include the token. If the API
// omits the device ID from the record, Reveal fills it in.
func Reveal(ctx context.Context, c *client.CrowdStrikeAPISpecification, deviceID, auditMessage string) (*models.UninstallTokenUninstallTokenV1, error) {
	label := "device " + deviceID
	if deviceID == BulkDeviceID {
		label = "bulk token"
	}

	params := sensor_update_policies.NewRevealUninstallTokenParams().WithContext(ctx)
	params.Body = &models.UninstallTokenRevealUninstallTokenReqV1{
		DeviceID:     &deviceID,
		AuditMessage: auditMessage,
	}

	resp, err := c.SensorUpdatePolicies.RevealUninstallToken(params)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, falcon.HandleAPIError(err, "RevealUninstallToken"))
	}
	if resp.Payload == nil {
		return nil, fmt.Errorf("reveal %s: empty response", label)
	}
	if err := gofalcon.AssertNoError(resp.Payload.Errors); err != nil {
		return nil, fmt.Errorf("reveal %s: %w", label, err)
	}
	for _, r := range resp.Payload.Resources {
		if r != nil && falcon.Deref(r.UninstallToken) != "" {
			if r.DeviceID == nil {
				r.DeviceID = &deviceID
			}
			return r, nil
		}
	}
	return nil, fmt.Errorf("reveal %s: no token returned", label)
}
