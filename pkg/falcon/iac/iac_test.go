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

package iac_test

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
	"github.com/crowdstrike/falcon-cli/pkg/falcon/iac"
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
		if r.URL.Path != "/iac/combined/detections/v1" {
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
			page = append(page, map[string]any{"detection_uuid": fmt.Sprintf("r%d", i)})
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
		params      iac.ListParams
		wantN       int
		wantLimits  []string
		wantOffsets []string
	}{
		{name: "limit under one page", total: 500, params: iac.ListParams{Limit: 30}, wantN: 30, wantLimits: []string{"30"}, wantOffsets: []string{""}},
		{name: "limit over one page asks only for the rest", total: 500, params: iac.ListParams{Limit: 250}, wantN: 250, wantLimits: []string{"100", "100", "50"}, wantOffsets: []string{"", "100", "200"}},
		{name: "no limit is one full page", total: 500, params: iac.ListParams{}, wantN: 100, wantLimits: []string{"100"}, wantOffsets: []string{""}},
		{name: "all", total: 250, params: iac.ListParams{All: true}, wantN: 250, wantLimits: []string{"100", "100", "100"}, wantOffsets: []string{"", "100", "200"}},
		{name: "every match returned stops on the total", total: 3, params: iac.ListParams{Limit: 30}, wantN: 3, wantLimits: []string{"30"}, wantOffsets: []string{""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &paged{total: tt.total}
			c := falcontest.NewClient(t, api.handler(t))
			var pages int
			got, total, err := iac.List(t.Context(), c, tt.params, func(_, _ int64) error { pages++; return nil })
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
	got, _, err := iac.List(t.Context(), c, iac.ListParams{Filter: "severity:'High'", Limit: 5}, nil)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("got %#v, %v; want an empty non-nil slice", got, err)
	}
	for _, want := range []string{"filter="} {
		if !strings.Contains(api.queries[0], want) {
			t.Errorf("query %q has no %s", api.queries[0], want)
		}
	}
}

// TestList_PastTheWindowFailsFast checks that a walk that needs more than the
// 10000 window stops after the first request, with no results: past the
// window the API answers HTTP 400.
func TestList_PastTheWindowFailsFast(t *testing.T) {
	t.Parallel()
	for _, p := range []iac.ListParams{{All: true}, {Limit: 10001}} {
		t.Run(fmt.Sprintf("%+v", p), func(t *testing.T) {
			t.Parallel()
			api := &paged{total: 14785}
			c := falcontest.NewClient(t, api.handler(t))
			got, total, err := iac.List(t.Context(), c, p, nil)
			depth, ok := errors.AsType[*falcon.DepthError](err)
			if !ok || depth.Depth != 10000 || depth.Total != 14785 {
				t.Fatalf("error = %v, want *falcon.DepthError{10000, 14785}", err)
			}
			if got != nil || total != 14785 || len(api.limits) != 1 {
				t.Errorf("got %d results, total %d, %d requests; want none, 14785, 1", len(got), total, len(api.limits))
			}
		})
	}
}

// TestList_NeverAsksPastTheWindow checks that a walk that only gets to the
// window later, because the matches grew, stops there with ErrMaxOffset and
// never sends an offset+limit past it.
func TestList_NeverAsksPastTheWindow(t *testing.T) {
	t.Parallel()
	api := &paged{total: 10500, firstTotal: 9990}
	c := falcontest.NewClient(t, api.handler(t))
	got, _, err := iac.List(t.Context(), c, iac.ListParams{All: true}, nil)
	if !errors.Is(err, falcon.ErrMaxOffset) || len(got) != 10000 {
		t.Fatalf("got %d results, error %v; want 10000 and ErrMaxOffset", len(got), err)
	}
	for i, l := range api.limits {
		off, _ := strconv.Atoi(api.offsets[i])
		n, _ := strconv.Atoi(l)
		if off+n > 10000 {
			t.Errorf("request %d asked for offset %d + limit %d, past the window", i, off, n)
		}
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}))

	_, _, err := iac.List(t.Context(), c, iac.ListParams{Limit: 10}, nil)
	if err == nil || !strings.Contains(err.Error(), "CombinedDetections: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}
