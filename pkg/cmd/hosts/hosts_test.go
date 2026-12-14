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
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

const (
	combinedPath = "/devices/combined/devices/v1"
	detailsPath  = "/devices/entities/devices/v2"
	nextCursor   = "FQluY2x1ZGVfY29udGV4dF91dWlk"
	webID        = "0a1b2c3d4e5f40718293a4b5c6d7e8f9"
	winID        = "1b2c3d4e5f60718293a4b5c6d7e8f90a"
	unknownID    = "ffffffffffff4fff8fffffffffffffff"
)

var (
	webHost = map[string]any{"device_id": webID, "hostname": "web-01", "status": "normal", "kernel_version": "5.15.0"}
	winHost = map[string]any{"device_id": winID, "hostname": "WIN-07", "status": "contained"}
)

var wellFormedID = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

func deviceID(h map[string]any) string {
	id, _ := h["device_id"].(string)
	return id
}

// writeDetails answers PostDeviceDetailsV2 the way the API does: the known
// hosts, plus one error per unknown ID. A well-formed unknown ID gets "No
// matching device found" and makes the status 404; a malformed one gets
// "invalid device id", which is 400 when no ID was well-formed.
func writeDetails(t *testing.T, w http.ResponseWriter, body string, known ...map[string]any) {
	t.Helper()
	var req struct {
		IDs []string `json:"ids"`
	}
	_ = json.Unmarshal([]byte(body), &req)

	resources, apiErrors := []any{}, []any{}
	status := http.StatusOK
	for _, id := range req.IDs {
		i := slices.IndexFunc(known, func(h map[string]any) bool { return strings.EqualFold(deviceID(h), id) })
		switch {
		case i >= 0:
			resources = append(resources, known[i])
		case wellFormedID.MatchString(id):
			apiErrors = append(apiErrors, map[string]any{"code": 404, "message": "No matching device found for ID " + strings.ToLower(id)})
			status = http.StatusNotFound
		default:
			apiErrors = append(apiErrors, map[string]any{"code": 400, "message": "invalid device id [" + id + "]"})
			if status == http.StatusOK {
				status = http.StatusBadRequest
			}
		}
	}
	falcontest.WriteJSON(t, w, status, map[string]any{"resources": resources, "errors": apiErrors})
}

// newHostsEnv serves a first page of two hosts with a next-page token, the
// last page (no token) when an offset is sent, and the web host from the
// details endpoint.
func newHostsEnv(t *testing.T) (*cmdtest.Env, *cmdtest.Recorder) {
	t.Helper()
	rec := cmdtest.NewRecorder(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case http.MethodGet + " " + combinedPath:
			next := nextCursor
			if r.URL.Query().Has("offset") {
				next = ""
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"meta":      map[string]any{"pagination": map[string]any{"total": 5, "next": next}},
				"resources": []any{webHost, winHost},
			})
		case http.MethodPost + " " + detailsPath:
			body, _ := io.ReadAll(r.Body)
			writeDetails(t, w, string(body), webHost)
		default:
			http.NotFound(w, r)
		}
	}))
	return cmdtest.NewEnv(t, rec), rec
}
