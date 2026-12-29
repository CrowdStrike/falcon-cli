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

package risks_test

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/risks"
)

// paged serves total results by offset and limit, with the total, and
// records the limit and offset of each request.
type paged struct {
	total int
	// firstTotal, when set, is the total reported on the first page, as if
	// matches were added during the walk. The fake serves total results.
	firstTotal int

	mu      sync.Mutex
	limits  []string
	offsets []string
	queries []string
}

func (p *paged) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cloud-security-risks/combined/cloud-risks/v1" {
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
			page = append(page, map[string]any{"id": fmt.Sprintf("r%d", i)})
		}
		total := p.total
		if p.firstTotal > 0 && offset == 0 {
			total = p.firstTotal
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": page,
			"meta":      map[string]any{"pagination": map[string]any{"total": total}},
		})
	})
}

func TestList_Walk(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		total       int
		params      risks.ListParams
		wantN       int
		wantLimits  []string
		wantOffsets []string
	}{
		{name: "limit under one page", total: 500, params: risks.ListParams{Limit: 30}, wantN: 30, wantLimits: []string{"30"}, wantOffsets: []string{"0"}},
		{name: "limit over one page asks only for the rest", total: 5000, params: risks.ListParams{Limit: 2500}, wantN: 2500, wantLimits: []string{"1000", "1000", "500"}, wantOffsets: []string{"0", "1000", "2000"}},
		{name: "no limit is one full page", total: 5000, params: risks.ListParams{}, wantN: 1000, wantLimits: []string{"1000"}, wantOffsets: []string{"0"}},
		{name: "all", total: 2500, params: risks.ListParams{All: true}, wantN: 2500, wantLimits: []string{"1000", "1000", "1000"}, wantOffsets: []string{"0", "1000", "2000"}},
		{name: "every match returned stops on the total", total: 3, params: risks.ListParams{Limit: 30}, wantN: 3, wantLimits: []string{"30"}, wantOffsets: []string{"0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &paged{total: tt.total}
			c := falcontest.NewClient(t, api.handler(t))
			var pages int
			got, total, err := risks.List(t.Context(), c, tt.params, func(_, _ int64) error { pages++; return nil })
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if len(got) != tt.wantN || total != int64(tt.total) {
				t.Errorf("got %d results, total %d; want %d, %d", len(got), total, tt.wantN, tt.total)
			}
			if !slices.Equal(api.limits, tt.wantLimits) || !slices.Equal(api.offsets, tt.wantOffsets) {
				t.Errorf("limits %v, offsets %v; want %v, %v", api.limits, api.offsets, tt.wantLimits, tt.wantOffsets)
			}
			if pages != len(tt.wantLimits) {
				t.Errorf("onPage called %d times, want once per page (%d)", pages, len(tt.wantLimits))
			}
		})
	}
}

func TestList_SendsTheQuery(t *testing.T) {
	t.Parallel()
	api := &paged{}
	c := falcontest.NewClient(t, api.handler(t))
	got, _, err := risks.List(t.Context(), c, risks.ListParams{Filter: "severity:'High'", Sort: "severity|desc", Limit: 5}, nil)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("got %#v, %v; want an empty non-nil slice", got, err)
	}
	for _, want := range []string{"filter=", "sort="} {
		if !strings.Contains(api.queries[0], want) {
			t.Errorf("query %q has no %s", api.queries[0], want)
		}
	}
}

// TestList_NoWindow checks that the walk does not stop at 10,000: the
// endpoint has no depth window.
func TestList_NoWindow(t *testing.T) {
	t.Parallel()
	api := &paged{total: 12192}
	c := falcontest.NewClient(t, api.handler(t))
	got, total, err := risks.List(t.Context(), c, risks.ListParams{All: true}, nil)
	if err != nil || len(got) != 12192 || total != 12192 {
		t.Fatalf("got %d results, total %d, error %v; want 12192, 12192, nil", len(got), total, err)
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}))

	_, _, err := risks.List(t.Context(), c, risks.ListParams{Limit: 10}, nil)
	if err == nil || !strings.Contains(err.Error(), "CombinedCloudRisks: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}

// The API returns remediation_plan as an object. gofalcon before v0.26.0
// modeled it as a string, and every List call failed to decode.
func TestList_RemediationPlanObject(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{
			"id": "r1",
			"remediation_plan": map[string]any{
				"summary": "Restrict the bucket policy",
				"steps":   []map[string]any{{"title": "Remove public access", "severity": "High"}},
			},
		}}})
	}))

	got, _, err := risks.List(t.Context(), c, risks.ListParams{Limit: 1}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 1 || got[0].RemediationPlan == nil {
		t.Fatalf("List() = %v, want one risk with a remediation plan", got)
	}
	plan := got[0].RemediationPlan
	if plan.Summary != "Restrict the bucket policy" || len(plan.Steps) != 1 || plan.Steps[0].Title != "Remove public access" {
		t.Errorf("RemediationPlan = %+v, want the summary and one step", plan)
	}
}
