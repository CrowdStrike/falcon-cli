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

package vulnerabilities_test

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/vulnerabilities"
)

const combinedPath = "/container-security/combined/vulnerabilities/v1"

// pagedVulns serves total vulnerabilities by offset and limit, with the
// total, and records the limit and offset of each request.
type pagedVulns struct {
	total int

	mu      sync.Mutex
	limits  []string
	offsets []string
	queries []string
}

func (p *pagedVulns) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != combinedPath {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		p.mu.Lock()
		p.limits = append(p.limits, q.Get("limit"))
		p.offsets = append(p.offsets, q.Get("offset"))
		p.queries = append(p.queries, r.URL.RawQuery)
		p.mu.Unlock()
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		page := []map[string]any{}
		for i := offset; i < min(offset+limit, p.total); i++ {
			page = append(page, map[string]any{"cve_id": fmt.Sprintf("CVE-%d", i)})
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": page,
			"meta":      map[string]any{"pagination": map[string]any{"total": p.total}},
		})
	})
}

func TestList(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		total       int
		params      vulnerabilities.ListParams
		wantN       int
		wantLimits  []string
		wantOffsets []string
	}{
		{name: "limit under one page", total: 500, params: vulnerabilities.ListParams{Limit: 30}, wantN: 30, wantLimits: []string{"30"}, wantOffsets: []string{""}},
		{name: "limit over one page asks only for the rest", total: 500, params: vulnerabilities.ListParams{Limit: 250}, wantN: 250, wantLimits: []string{"100", "100", "50"}, wantOffsets: []string{"", "100", "200"}},
		{name: "no limit is one full page", total: 500, params: vulnerabilities.ListParams{}, wantN: 100, wantLimits: []string{"100"}, wantOffsets: []string{""}},
		{name: "all", total: 250, params: vulnerabilities.ListParams{All: true}, wantN: 250, wantLimits: []string{"100", "100", "100"}, wantOffsets: []string{"", "100", "200"}},
		{name: "all at the window", total: 10000, params: vulnerabilities.ListParams{All: true}, wantN: 10000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &pagedVulns{total: tt.total}
			c := falcontest.NewClient(t, api.handler(t))
			got, total, err := vulnerabilities.List(t.Context(), c, tt.params, nil)
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			if len(got) != tt.wantN || total != int64(tt.total) {
				t.Errorf("List() = %d, total %d; want %d, %d", len(got), total, tt.wantN, tt.total)
			}
			if tt.wantLimits != nil && (!slices.Equal(api.limits, tt.wantLimits) || !slices.Equal(api.offsets, tt.wantOffsets)) {
				t.Errorf("limits %v, offsets %v; want %v, %v", api.limits, api.offsets, tt.wantLimits, tt.wantOffsets)
			}
		})
	}
}

func TestList_SendsTheFilter(t *testing.T) {
	t.Parallel()
	api := &pagedVulns{}
	c := falcontest.NewClient(t, api.handler(t))
	got, _, err := vulnerabilities.List(t.Context(), c, vulnerabilities.ListParams{Filter: "severity:'CRITICAL'", Limit: 5}, nil)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("List() = %#v, %v; want an empty non-nil slice", got, err)
	}
	if !strings.Contains(api.queries[0], "filter=severity") {
		t.Errorf("query %q has no filter", api.queries[0])
	}
}

// TestList_PastTheWindowFailsFast checks that a walk that needs more than the
// 10000 window stops after the first request, with no results: past the
// window the API answers HTTP 500.
func TestList_PastTheWindowFailsFast(t *testing.T) {
	t.Parallel()
	for _, p := range []vulnerabilities.ListParams{{All: true}, {Limit: 10001}} {
		t.Run(fmt.Sprintf("%+v", p), func(t *testing.T) {
			t.Parallel()
			api := &pagedVulns{total: 22000}
			c := falcontest.NewClient(t, api.handler(t))
			got, total, err := vulnerabilities.List(t.Context(), c, p, nil)
			depth, ok := errors.AsType[*falcon.DepthError](err)
			if !ok || depth.Depth != 10000 || depth.Total != 22000 {
				t.Fatalf("List() error = %v, want *falcon.DepthError{10000, 22000}", err)
			}
			if got != nil || total != 22000 || len(api.limits) != 1 {
				t.Errorf("List() = %d results, total %d, %d requests; want none, 22000, 1", len(got), total, len(api.limits))
			}
		})
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}))

	_, _, err := vulnerabilities.List(t.Context(), c, vulnerabilities.ListParams{Limit: 10}, nil)
	if err == nil || !strings.Contains(err.Error(), "ReadCombinedVulnerabilities: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}
