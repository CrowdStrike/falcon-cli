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

package hosts_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
)

const (
	combinedPath = "/devices/combined/devices/v1"
	detailsPath  = "/devices/entities/devices/v2"
	queryPath    = "/devices/queries/devices/v1"
	actionPath   = "/devices/entities/devices-actions/v2"
)

var forbidden = map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}}

func TestList(t *testing.T) {
	t.Parallel()
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != combinedPath {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"next": "tok2", "total": 7}},
			"resources": []map[string]any{{"device_id": "a"}, {"device_id": "b"}},
		})
	}))

	got, err := hosts.List(t.Context(), c, hosts.ListParams{Filter: "platform_name:'Linux'", Sort: "hostname.asc", Limit: 2, Fields: "device_id,hostname"}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got.Devices) != 2 || *got.Devices[0].DeviceID != "a" || *got.Devices[1].DeviceID != "b" {
		t.Errorf("List().Devices = %v, want devices a, b", got.Devices)
	}
	if got.Total != 7 {
		t.Errorf("List().Total = %d, want 7", got.Total)
	}
	for _, want := range []string{"limit=2", "filter=platform_name", "sort=hostname.asc", "fields=device_id%2Chostname"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if strings.Contains(gotQuery, "offset=") {
		t.Errorf("query %q sends an offset on the first page", gotQuery)
	}
}

func TestList_LimitPagesForTheCaller(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		params      hosts.ListParams
		total       int
		wantDevices int
		wantLimits  []string
	}{
		{name: "small limit is one small request", params: hosts.ListParams{Limit: 5}, total: 50000, wantDevices: 5, wantLimits: []string{"5"}},
		{name: "limit over one page asks only for the rest", params: hosts.ListParams{Limit: 12000}, total: 50000, wantDevices: 12000, wantLimits: []string{"10000", "2000"}},
		{name: "limit over the total stops at the last page", params: hosts.ListParams{Limit: 50}, total: 7, wantDevices: 7, wantLimits: []string{"50"}},
		{name: "all walks every page", params: hosts.ListParams{All: true}, total: 25000, wantDevices: 25000, wantLimits: []string{"10000", "10000", "10000"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var limits, offsets []string
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				limits = append(limits, q.Get("limit"))
				offsets = append(offsets, q.Get("offset"))
				start := 0
				if q.Has("offset") {
					_, _ = fmt.Sscanf(q.Get("offset"), "at-%d", &start)
				}
				var limit int
				_, _ = fmt.Sscanf(q.Get("limit"), "%d", &limit)
				n := min(limit, tt.total-start)
				devices := make([]map[string]any, n)
				for i := range devices {
					devices[i] = map[string]any{"device_id": fmt.Sprintf("d%d", start+i)}
				}
				next := ""
				if start+n < tt.total {
					next = fmt.Sprintf("at-%d", start+n)
				}
				falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
					"meta":      map[string]any{"pagination": map[string]any{"next": next, "total": tt.total}},
					"resources": devices,
				})
			}))

			var lastFetched int64
			got, err := hosts.List(t.Context(), c, tt.params, func(fetched, _ int64) error { lastFetched = fetched; return nil })
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			if len(got.Devices) != tt.wantDevices || got.Total != int64(tt.total) || lastFetched != int64(tt.wantDevices) {
				t.Errorf("List() = %d devices, total %d, progress %d; want %d, %d", len(got.Devices), got.Total, lastFetched, tt.wantDevices, tt.total)
			}
			if strings.Join(limits, ",") != strings.Join(tt.wantLimits, ",") {
				t.Errorf("request limits = %v, want %v", limits, tt.wantLimits)
			}
			for i, off := range offsets {
				if want := ""; i == 0 && off != want {
					t.Errorf("first request offset = %q, want none", off)
				}
				if i > 0 && off == "" {
					t.Errorf("request %d has no offset token", i)
				}
			}
		})
	}
}

func TestList_OnPageErrorStopsTheWalk(t *testing.T) {
	t.Parallel()
	requests := 0
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"next": "tok", "total": 50000}},
			"resources": []map[string]any{{"device_id": "a"}},
		})
	}))

	stop := errors.New("stop")
	_, err := hosts.List(t.Context(), c, hosts.ListParams{All: true}, func(int64, int64) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatalf("List() error = %v, want the onPage error unchanged", err)
	}
	if requests != 1 {
		t.Errorf("requests = %d, want 1", requests)
	}
}

func TestList_EmptyPage(t *testing.T) {
	t.Parallel()
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": nil})
	}))

	got, err := hosts.List(t.Context(), c, hosts.ListParams{Limit: 10}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if got.Devices == nil || len(got.Devices) != 0 {
		t.Errorf("List() = %#v, want an empty non-nil list", got)
	}
	for _, unwanted := range []string{"offset=", "filter=", "sort=", "fields="} {
		if strings.Contains(gotQuery, unwanted) {
			t.Errorf("query %q has %q, want it omitted when empty", gotQuery, unwanted)
		}
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, forbidden)
	}))

	_, err := hosts.List(t.Context(), c, hosts.ListParams{Limit: 10}, nil)
	if err == nil || !strings.Contains(err.Error(), "Hosts: Read") {
		t.Errorf("List() error = %v, want the Hosts: Read scope hint", err)
	}
}

func TestGet(t *testing.T) {
	t.Parallel()
	var gotIDs []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != detailsPath {
			http.NotFound(w, r)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		var body struct {
			IDs []string `json:"ids"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("decode body %q: %v", raw, err)
		}
		gotIDs = body.IDs
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"device_id": "a"}}})
	}))

	got, err := hosts.Get(t.Context(), c, []string{"a", "missing"})
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if len(got) != 1 || *got[0].DeviceID != "a" {
		t.Errorf("Get() = %v, want device a", got)
	}
	if strings.Join(gotIDs, ",") != "a,missing" {
		t.Errorf("request ids = %v, want [a missing]", gotIDs)
	}
}

func TestGet_ChunksLargeRequests(t *testing.T) {
	t.Parallel()
	var batchSizes []int
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		batchSizes = append(batchSizes, len(body.IDs))
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
	}))

	ids := make([]string, 5001)
	for i := range ids {
		ids[i] = "id"
	}
	got, err := hosts.Get(t.Context(), c, ids)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if got == nil {
		t.Error("Get() = nil, want an empty non-nil slice")
	}
	if len(batchSizes) != 2 || batchSizes[0] != 5000 || batchSizes[1] != 1 {
		t.Errorf("batch sizes = %v, want [5000 1]", batchSizes)
	}
}

func TestGet_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, forbidden)
	}))

	_, err := hosts.Get(t.Context(), c, []string{"a"})
	if err == nil || !strings.Contains(err.Error(), "PostDeviceDetailsV2") {
		t.Errorf("Get() error = %v, want it to name PostDeviceDetailsV2", err)
	}
}

func TestQueryIDs(t *testing.T) {
	t.Parallel()
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != queryPath {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"total": 9}},
			"resources": []string{"a", "b"},
		})
	}))

	ids, total, err := hosts.QueryIDs(t.Context(), c, "hostname:'web'", 2)
	if err != nil {
		t.Fatalf("QueryIDs() error = %v", err)
	}
	if strings.Join(ids, ",") != "a,b" || total != 9 {
		t.Errorf("QueryIDs() = %v, %d, want [a b], 9", ids, total)
	}
	for _, want := range []string{"limit=2", "filter=hostname"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
}

func TestQueryIDs_NoMeta(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": nil})
	}))

	ids, total, err := hosts.QueryIDs(t.Context(), c, "hostname:'none'", 10)
	if err != nil {
		t.Fatalf("QueryIDs() error = %v", err)
	}
	if ids == nil || len(ids) != 0 || total != 0 {
		t.Errorf("QueryIDs() = %#v, %d, want an empty non-nil slice and 0", ids, total)
	}
}

func TestQueryIDs_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, forbidden)
	}))

	_, _, err := hosts.QueryIDs(t.Context(), c, "hostname:'x'", 10)
	if err == nil || !strings.Contains(err.Error(), "Hosts: Read") {
		t.Errorf("QueryIDs() error = %v, want the Hosts: Read scope hint", err)
	}
}

func TestListAll(t *testing.T) {
	t.Parallel()
	var gotOffsets, gotLimits []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != combinedPath {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		gotOffsets = append(gotOffsets, q.Get("offset"))
		gotLimits = append(gotLimits, q.Get("limit"))
		if q.Get("filter") != "tags:'x'" {
			t.Errorf("filter = %q, want tags:'x'", q.Get("filter"))
		}
		if q.Get("offset") == "" {
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"meta":      map[string]any{"pagination": map[string]any{"next": "tok2"}},
				"resources": []map[string]any{{"device_id": "a"}},
			})
			return
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"device_id": "b"}}})
	}))

	got, err := hosts.ListAll(t.Context(), c, "tags:'x'")
	if err != nil {
		t.Fatalf("ListAll() error = %v", err)
	}
	if len(got) != 2 || *got[0].DeviceID != "a" || *got[1].DeviceID != "b" {
		t.Errorf("ListAll() = %v, want devices a, b", got)
	}
	if strings.Join(gotOffsets, ",") != ",tok2" {
		t.Errorf("offsets = %q, want none then tok2", gotOffsets)
	}
	if gotLimits[0] != "10000" {
		t.Errorf("limit = %q, want the API maximum 10000", gotLimits[0])
	}
}

func TestListAll_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, forbidden)
	}))

	_, err := hosts.ListAll(t.Context(), c, "tags:'x'")
	if err == nil || !strings.Contains(err.Error(), "Hosts: Read") {
		t.Errorf("ListAll() error = %v, want the Hosts: Read scope hint", err)
	}
}

func TestPerformAction(t *testing.T) {
	t.Parallel()

	affected := map[string]any{
		"resources": []map[string]any{{"id": "a"}},
		"errors":    []map[string]any{{"code": 409, "message": "Device b is already contained"}},
	}
	tests := []struct {
		name        string
		status      int
		body        map[string]any
		wantPayload bool
		wantErr     string
	}{
		{name: "202 returns the payload", status: http.StatusAccepted, body: map[string]any{"resources": []map[string]any{{"id": "a"}}}, wantPayload: true},
		{name: "409 keeps the per-host payload", status: http.StatusConflict, body: affected, wantPayload: true, wantErr: "PerformActionV2"},
		{name: "500 keeps the per-host payload", status: http.StatusInternalServerError, body: affected, wantPayload: true, wantErr: "server error"},
		{name: "403 has no per-host payload and names the scope", status: http.StatusForbidden, body: forbidden, wantErr: "Required scope: Hosts: Write"},
		{name: "429 has no per-host payload", status: http.StatusTooManyRequests, body: forbidden, wantErr: "rate limited"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var gotAction string
			var gotIDs []string
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != actionPath {
					http.NotFound(w, r)
					return
				}
				gotAction = r.URL.Query().Get("action_name")
				var body struct {
					IDs []string `json:"ids"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode body: %v", err)
				}
				gotIDs = body.IDs
				falcontest.WriteJSON(t, w, tt.status, tt.body)
			}))

			payload, err := hosts.PerformAction(t.Context(), c, hosts.ActionLiftContainment, []string{"a", "b"})
			if gotAction != "lift_containment" || strings.Join(gotIDs, ",") != "a,b" {
				t.Errorf("request action_name=%q ids=%v, want lift_containment and [a b]", gotAction, gotIDs)
			}
			if (payload != nil) != tt.wantPayload {
				t.Errorf("payload = %v, want present: %v", payload, tt.wantPayload)
			}
			if tt.wantPayload && (len(payload.Resources) != 1 || *payload.Resources[0].ID != "a") {
				t.Errorf("payload resources = %v, want [a]", payload.Resources)
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("PerformAction() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("PerformAction() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestGet_UnknownIDs(t *testing.T) {
	t.Parallel()

	invalidID := func(id string) map[string]any {
		return map[string]any{"code": 400, "message": "invalid device id [" + id + "]"}
	}
	noMatch := func(id string) map[string]any {
		return map[string]any{"code": 404, "message": "No matching device found for ID " + id}
	}
	tests := []struct {
		name    string
		status  int
		body    map[string]any
		raw     string
		want    []string
		wantErr string
	}{
		{
			name:   "400 for malformed IDs keeps the hosts that were found",
			status: http.StatusBadRequest,
			body: map[string]any{
				"resources": []map[string]any{{"device_id": "a"}},
				"errors":    []map[string]any{invalidID("x"), invalidID("y")},
			},
			want: []string{"a"},
		},
		{
			name:   "404 for well-formed unknown IDs keeps the hosts that were found",
			status: http.StatusNotFound,
			body: map[string]any{
				"resources": []map[string]any{{"device_id": "a"}},
				"errors":    []map[string]any{noMatch("x"), noMatch("y")},
			},
			want: []string{"a"},
		},
		{
			name:   "404 mixing malformed and well-formed unknown IDs keeps the hosts that were found",
			status: http.StatusNotFound,
			body: map[string]any{
				"resources": []map[string]any{{"device_id": "a"}},
				"errors":    []map[string]any{invalidID("x"), noMatch("y")},
			},
			want: []string{"a"},
		},
		{
			name:   "only unknown IDs is an empty result",
			status: http.StatusNotFound,
			body:   map[string]any{"resources": []map[string]any{}, "errors": []map[string]any{noMatch("x")}},
			want:   []string{},
		},
		{
			name:    "another 400 is an error with the API message",
			status:  http.StatusBadRequest,
			body:    map[string]any{"resources": []map[string]any{}, "errors": []map[string]any{{"code": 400, "message": "number of ids over limit of 5000"}}},
			wantErr: "number of ids over limit of 5000",
		},
		{
			name:    "a 400 mixing unknown IDs and another error is an error",
			status:  http.StatusBadRequest,
			body:    map[string]any{"resources": []map[string]any{{"device_id": "a"}}, "errors": []map[string]any{invalidID("x"), {"code": 400, "message": "boom"}}},
			wantErr: "boom",
		},
		{
			name:    "a 404 mixing unknown IDs and another error is an error",
			status:  http.StatusNotFound,
			body:    map[string]any{"resources": []map[string]any{{"device_id": "a"}}, "errors": []map[string]any{noMatch("x"), {"code": 404, "message": "boom"}}},
			wantErr: "resource not found (HTTP 404)",
		},
		{
			name:    "a 400 with no errors is an error",
			status:  http.StatusBadRequest,
			body:    map[string]any{"resources": []map[string]any{{"device_id": "a"}}},
			wantErr: "bad request (HTTP 400)",
		},
		{
			name:    "a 404 with no errors is an error",
			status:  http.StatusNotFound,
			body:    map[string]any{"resources": []map[string]any{{"device_id": "a"}}},
			wantErr: "resource not found (HTTP 404)",
		},
		{
			name:    "an undecodable 400 is an error",
			status:  http.StatusBadRequest,
			raw:     "not json",
			wantErr: "bad request (HTTP 400)",
		},
		{
			name:    "an undecodable 404 is an error",
			status:  http.StatusNotFound,
			raw:     "not json",
			wantErr: "resource not found (HTTP 404)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tt.raw != "" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tt.status)
					_, _ = w.Write([]byte(tt.raw))
					return
				}
				falcontest.WriteJSON(t, w, tt.status, tt.body)
			}))

			got, err := hosts.Get(t.Context(), c, []string{"a", "x", "y"})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("Get() error = %v, want it to contain %q", err, tt.wantErr)
				}
				if err != nil && !strings.Contains(err.Error(), "PostDeviceDetailsV2") {
					t.Errorf("Get() error = %v, want it to name PostDeviceDetailsV2", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Get() error = %v", err)
			}
			if got == nil {
				t.Fatal("Get() = nil, want a non-nil slice")
			}
			ids := make([]string, len(got))
			for i, d := range got {
				ids[i] = *d.DeviceID
			}
			if strings.Join(ids, ",") != strings.Join(tt.want, ",") {
				t.Errorf("Get() device IDs = %v, want %v", ids, tt.want)
			}
		})
	}
}
