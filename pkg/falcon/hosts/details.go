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
	"fmt"
	"net/http"
	"regexp"
	"strings"

	hostsapi "github.com/crowdstrike/gofalcon/falcon/client/hosts"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/runtime"
)

// unknownIDMessage matches the errors PostDeviceDetailsV2 reports for each
// requested ID that has no host record: "invalid device id [abc]" (HTTP 400)
// for an ID that is not a well-formed device ID, and "No matching device found
// for ID <id>" (HTTP 404) for a well-formed one. A request with both kinds is
// answered with HTTP 404 and lists both.
var unknownIDMessage = regexp.MustCompile(`^(invalid device id \[[^\]]*\]|No matching device found for ID \S+)$`)

// detailsError is an HTTP 400 or 404 response of PostDeviceDetailsV2 with its
// body decoded. gofalcon has no reader for either status, so without it the
// body, which still lists the hosts that were found, would be discarded.
type detailsError struct {
	status  int
	Payload *models.DeviceapiDeviceDetailsResponseSwagger
}

// Code returns the HTTP status, so falcon.StatusCode recognizes the error.
func (e *detailsError) Code() int { return e.status }

// Error reports the API's error messages.
func (e *detailsError) Error() string {
	msgs := make([]string, 0, len(e.Payload.Errors))
	for _, apiErr := range e.Payload.Errors {
		if apiErr != nil && apiErr.Message != nil {
			msgs = append(msgs, *apiErr.Message)
		}
	}
	return fmt.Sprintf("[POST /devices/entities/devices/v2][%d] %s", e.status, strings.Join(msgs, "; "))
}

// onlyUnknownIDs reports whether every error in the response is an unknown
// device ID, so the hosts in Resources are a complete answer for the rest.
func (e *detailsError) onlyUnknownIDs() bool {
	if len(e.Payload.Errors) == 0 {
		return false
	}
	for _, apiErr := range e.Payload.Errors {
		if apiErr == nil || apiErr.Message == nil || !unknownIDMessage.MatchString(*apiErr.Message) {
			return false
		}
	}
	return true
}

// detailsReader decodes the HTTP 400 and 404 bodies of PostDeviceDetailsV2
// into a detailsError and leaves every other status to the generated reader.
type detailsReader struct {
	runtime.ClientResponseReader
}

// ReadResponse implements runtime.ClientResponseReader.
func (r detailsReader) ReadResponse(resp runtime.ClientResponse, consumer runtime.Consumer) (any, error) {
	if resp.Code() != http.StatusBadRequest && resp.Code() != http.StatusNotFound {
		return r.ClientResponseReader.ReadResponse(resp, consumer)
	}
	payload := &models.DeviceapiDeviceDetailsResponseSwagger{}
	if err := consumer.Consume(resp.Body(), payload); err != nil {
		return nil, runtime.NewAPIError("[POST /devices/entities/devices/v2] PostDeviceDetailsV2", resp, resp.Code())
	}
	return nil, &detailsError{status: resp.Code(), Payload: payload}
}

// withDetailsReader installs detailsReader on a PostDeviceDetailsV2 call.
func withDetailsReader(op *runtime.ClientOperation) {
	op.Reader = detailsReader{ClientResponseReader: op.Reader}
}

// Ensure the option has the generated ClientOption type.
var _ hostsapi.ClientOption = withDetailsReader
