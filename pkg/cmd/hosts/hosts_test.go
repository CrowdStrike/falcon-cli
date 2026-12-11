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

	"github.com/crowdstrike/falcon-cli/pkg/cmd/cmdtest"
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

func TestList(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantOut    []string
		notOut     []string
		wantErrOut []string
	}{
		{
			name:       "table on stdout, next page hint on stderr",
			args:       []string{"--limit", "2"},
			wantOut:    []string{"DEVICE_ID", "web-01", "WIN-07", "contained"},
			notOut:     []string{nextCursor},
			wantErrOut: []string{"Fetched 2 of 5 matching hosts", "--offset " + nextCursor},
		},
		{
			name:       "csv keeps the token off stdout",
			args:       []string{"--output", "csv", "--columns", "hostname,status"},
			wantOut:    []string{"HOSTNAME,STATUS\n", "WIN-07,contained\n"},
			notOut:     []string{nextCursor},
			wantErrOut: []string{nextCursor},
		},
		{
			name:    "client-side grep",
			args:    []string{"--grep", "contained", "--columns", "hostname"},
			wantOut: []string{"WIN-07"},
			notOut:  []string{"web-01"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, _ := newHostsEnv(t)

			out, errOut, err := env.Run(NewHostsCmd(env.Factory), append([]string{"list"}, tt.args...)...)
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			for _, s := range tt.wantOut {
				if !strings.Contains(out, s) {
					t.Errorf("stdout missing %q:\n%s", s, out)
				}
			}
			for _, s := range tt.notOut {
				if strings.Contains(out, s) {
					t.Errorf("stdout contains %q:\n%s", s, out)
				}
			}
			for _, s := range tt.wantErrOut {
				if !strings.Contains(errOut, s) {
					t.Errorf("stderr missing %q:\n%s", s, errOut)
				}
			}
		})
	}
}

func TestList_JSONIsTheFullRecord(t *testing.T) {
	t.Parallel()
	env, _ := newHostsEnv(t)

	out, _, err := env.Run(NewHostsCmd(env.Factory), "list", "--output", "json")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	var devices []map[string]any
	if err := json.Unmarshal([]byte(out), &devices); err != nil {
		t.Fatalf("stdout is not a JSON array: %v\n%s", err, out)
	}
	if len(devices) != 2 || devices[0]["kernel_version"] != "5.15.0" {
		t.Errorf("devices = %v, want 2 full records", devices)
	}
}

func TestList_LastPagePrintsNoHint(t *testing.T) {
	t.Parallel()
	env, rec := newHostsEnv(t)

	_, errOut, err := env.Run(NewHostsCmd(env.Factory), "list", "--offset", nextCursor)
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty on the last page", errOut)
	}
	if got := rec.Requests(combinedPath)[0].Query.Get("offset"); got != nextCursor {
		t.Errorf("offset sent = %q, want %q", got, nextCursor)
	}
}

func TestList_InvalidLimitSkipsAPI(t *testing.T) {
	t.Parallel()

	for _, limit := range []string{"0", "10001"} {
		t.Run(limit, func(t *testing.T) {
			t.Parallel()
			env, rec := newHostsEnv(t)

			_, _, err := env.Run(NewHostsCmd(env.Factory), "list", "--limit", limit)
			if err == nil || !strings.Contains(err.Error(), "between 1 and 10000") {
				t.Fatalf("list error = %v, want a range error", err)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

func TestGet(t *testing.T) {
	t.Parallel()
	env, rec := newHostsEnv(t)

	out, errOut, err := env.Run(NewHostsCmd(env.Factory), "get", webID, webID, " ", unknownID)
	if err != nil {
		t.Fatalf("get error = %v", err)
	}
	if !strings.Contains(out, "web-01") {
		t.Errorf("stdout missing web-01:\n%s", out)
	}
	if !strings.Contains(errOut, "Not found: "+unknownID) {
		t.Errorf("stderr = %q, want it to report %s", errOut, unknownID)
	}

	reqs := rec.Requests(detailsPath)
	if len(reqs) != 1 {
		t.Fatalf("details requests = %d, want 1", len(reqs))
	}
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.Unmarshal([]byte(reqs[0].Body), &body); err != nil {
		t.Fatalf("decode request body: %v", err)
	}
	if want := []string{webID, unknownID}; !slices.Equal(body.IDs, want) {
		t.Errorf("ids sent = %q, want %q", body.IDs, want)
	}
}

// TestGet_UnknownIDs checks that IDs the API rejects (HTTP 400 for malformed,
// 404 for well-formed ones with no host) are reported as not found and the
// found hosts are still printed.
func TestGet_UnknownIDs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		ids         []string
		wantHosts   int
		wantMissing string
	}{
		{name: "malformed and unknown alongside a found host", ids: []string{webID, "abc123", unknownID}, wantHosts: 1, wantMissing: "abc123, " + unknownID},
		{name: "only a malformed ID", ids: []string{"abc123"}, wantMissing: "abc123"},
		{name: "only an unknown well-formed ID", ids: []string{unknownID}, wantMissing: unknownID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, _ := newHostsEnv(t)

			out, errOut, err := env.Run(NewHostsCmd(env.Factory), append(append([]string{"get"}, tt.ids...), "--output", "json")...)
			if err != nil {
				t.Fatalf("get error = %v", err)
			}
			var devices []map[string]any
			if err := json.Unmarshal([]byte(out), &devices); err != nil {
				t.Fatalf("stdout is not a JSON array: %v\n%s", err, out)
			}
			if len(devices) != tt.wantHosts {
				t.Errorf("hosts = %d, want %d", len(devices), tt.wantHosts)
			}
			if !strings.Contains(errOut, "Not found: "+tt.wantMissing) {
				t.Errorf("stderr = %q, want Not found: %s", errOut, tt.wantMissing)
			}
		})
	}
}

func TestGet_RequiresAnID(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"get"}, {"get", " ", ""}} {
		t.Run(strings.Join(args, ","), func(t *testing.T) {
			t.Parallel()
			env, rec := newHostsEnv(t)

			if _, _, err := env.Run(NewHostsCmd(env.Factory), args...); err == nil {
				t.Fatal("get succeeded without a device ID")
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}
