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

package compliance_test

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/compliance"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

// paged serves total results by offset and limit, with the total, and
// records the limit and offset of each request.
type paged struct {
	total int
	// firstTotal, when set, is the total reported on the first page, as if
	// matches were added during the walk. The fake serves total results.
	firstTotal int

	mu             sync.Mutex
	limits         []string
	offsets        []string
	queries        []string
	entityRequests int
}

func (p *paged) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cloud-policies/entities/compliance/controls/v1" {
			p.mu.Lock()
			p.entityRequests++
			p.mu.Unlock()
			res := []map[string]any{}
			for _, id := range r.URL.Query()["ids"] {
				res = append(res, map[string]any{"code": id})
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": res})
			return
		}
		if r.URL.Path != "/cloud-policies/queries/compliance/controls/v1" {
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
		page := []string{}
		for i := offset; i < min(offset+limit, p.total); i++ {
			page = append(page, fmt.Sprintf("r%d", i))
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

func (p *paged) batches() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.entityRequests
}

func TestList_Walk(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		total       int
		params      compliance.ListControlsParams
		wantN       int
		wantLimits  []string
		wantOffsets []string
	}{
		{name: "limit under one page", total: 500, params: compliance.ListControlsParams{Limit: 30}, wantN: 30, wantLimits: []string{"30"}, wantOffsets: []string{"0"}},
		{name: "limit over one page asks only for the rest", total: 2500, params: compliance.ListControlsParams{Limit: 1250}, wantN: 1250, wantLimits: []string{"500", "500", "250"}, wantOffsets: []string{"0", "500", "1000"}},
		{name: "no limit is one full page", total: 2500, params: compliance.ListControlsParams{}, wantN: 500, wantLimits: []string{"500"}, wantOffsets: []string{"0"}},
		{name: "all", total: 1250, params: compliance.ListControlsParams{All: true}, wantN: 1250, wantLimits: []string{"500", "500", "500"}, wantOffsets: []string{"0", "500", "1000"}},
		{name: "every match returned stops on the total", total: 3, params: compliance.ListControlsParams{Limit: 30}, wantN: 3, wantLimits: []string{"30"}, wantOffsets: []string{"0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &paged{total: tt.total}
			c := falcontest.NewClient(t, api.handler(t))
			var pages int
			got, total, err := compliance.ListControls(t.Context(), c, tt.params, func(_, _ int64) error { pages++; return nil })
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
	got, _, err := compliance.ListControls(t.Context(), c, compliance.ListControlsParams{Filter: "compliance_control_authority:'CIS'", Sort: "compliance_control_name|asc", Limit: 5}, nil)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("got %#v, %v; want an empty non-nil slice", got, err)
	}
	for _, want := range []string{"filter=", "sort="} {
		if !strings.Contains(api.queries[0], want) {
			t.Errorf("query %q has no %s", api.queries[0], want)
		}
	}
}

// TestList_FetchesTheDetailsInBatches checks that the details of the walked
// IDs are fetched in batches of falcon.MaxIDsPerRequest, in the order of the
// IDs.
func TestList_FetchesTheDetailsInBatches(t *testing.T) {
	t.Parallel()
	api := &paged{total: 1000}
	c := falcontest.NewClient(t, api.handler(t))
	got, _, err := compliance.ListControls(t.Context(), c, compliance.ListControlsParams{Limit: 250}, nil)
	if err != nil || len(got) != 250 {
		t.Fatalf("got %d results, error %v; want 250", len(got), err)
	}
	if first, last := falcon.Deref(got[0].Code), falcon.Deref(got[len(got)-1].Code); first != "r0" || last != "r249" {
		t.Errorf("results run from %q to %q, want r0 to r249", first, last)
	}
	if n := api.batches(); n != 3 {
		t.Errorf("detail requests = %d, want 3 batches for 250 IDs", n)
	}
}

// TestList_NoWindow checks that the walk does not stop at 10,000: the
// endpoint has no depth window.
func TestList_NoWindow(t *testing.T) {
	t.Parallel()
	api := &paged{total: 12192}
	c := falcontest.NewClient(t, api.handler(t))
	got, total, err := compliance.ListControls(t.Context(), c, compliance.ListControlsParams{All: true}, nil)
	if err != nil || len(got) != 12192 || total != 12192 {
		t.Fatalf("got %d results, total %d, error %v; want 12192, 12192, nil", len(got), total, err)
	}
}
