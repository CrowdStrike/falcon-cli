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

package hosts

import (
	"errors"
	"regexp"

	hostsapi "github.com/crowdstrike/gofalcon/falcon/client/hosts"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// unknownIDMessage matches the errors PostDeviceDetailsV2 reports for each
// requested ID that has no host record: "invalid device id [abc]" (HTTP 400)
// for an ID that is not a well-formed device ID, and "No matching device found
// for ID <id>" (HTTP 404) for a well-formed one. A request with both kinds is
// answered with HTTP 404 and lists both.
var unknownIDMessage = regexp.MustCompile(`^(invalid device id \[[^\]]*\]|No matching device found for ID \S+)$`)

// unknownIDsPayload returns the body of a PostDeviceDetailsV2 HTTP 400 or 404
// whose every error is an unknown device ID, so the hosts in its Resources are
// a complete answer for the other IDs. It returns nil for any other error.
func unknownIDsPayload(err error) *models.DeviceapiDeviceDetailsResponseSwagger {
	var payload *models.DeviceapiDeviceDetailsResponseSwagger
	var badRequest *hostsapi.PostDeviceDetailsV2BadRequest
	var notFound *hostsapi.PostDeviceDetailsV2NotFound
	switch {
	case errors.As(err, &badRequest):
		payload = badRequest.Payload
	case errors.As(err, &notFound):
		payload = notFound.Payload
	}
	if payload == nil || len(payload.Errors) == 0 {
		return nil
	}
	for _, apiErr := range payload.Errors {
		if apiErr == nil || apiErr.Message == nil || !unknownIDMessage.MatchString(*apiErr.Message) {
			return nil
		}
	}
	return payload
}
