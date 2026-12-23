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

package assets_test

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/assets"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

const (
	queryPath    = "/cloud-security-assets/queries/resources/v1"
	entitiesPath = "/cloud-security-assets/entities/resources/v1"
)

// cursorAPI serves total IDs ("id-0", "id-1", ...) in pages linked by an
// after token, as the live API does: the next token is meta.next, the total
// is meta.pagination.total, and the last page still has a token, so the page
// after it is empty. It records each query and each entities batch.
type cursorAPI struct {
	t     *testing.T
	total int
	// failAfter, when set, makes the page with that after token fail.
	failAfter string
	// noTotal leaves meta.pagination out.
	noTotal bool

	mu      sync.Mutex
	limits  []string
	afters  []string
	offsets []string
	filter  string
	sort    string
	batches [][]string
}

func (f *cursorAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch r.URL.Path {
	case queryPath:
		f.mu.Lock()
		f.limits = append(f.limits, q.Get("limit"))
		f.afters = append(f.afters, q.Get("after"))
		if q.Has("offset") {
			f.offsets = append(f.offsets, q.Get("offset"))
		}
		f.filter, f.sort = q.Get("filter"), q.Get("sort")
		f.mu.Unlock()
		if f.failAfter != "" && q.Get("after") == f.failAfter {
			falcontest.WriteJSON(f.t, w, http.StatusInternalServerError, map[string]any{"errors": []any{}})
			return
		}
		start := 0
		if a := q.Get("after"); a != "" {
			start, _ = strconv.Atoi(strings.TrimPrefix(a, "tok-"))
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		ids := []string{}
		for i := start; i < min(start+limit, f.total); i++ {
			ids = append(ids, fmt.Sprintf("id-%d", i))
		}
		meta := map[string]any{"next": ""}
		if len(ids) > 0 {
			meta["next"] = fmt.Sprintf("tok-%d", start+len(ids))
		}
		if !f.noTotal {
			meta["pagination"] = map[string]any{"limit": limit, "total": f.total}
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{"resources": ids, "meta": meta})
	case entitiesPath:
		ids := q["ids"]
		f.mu.Lock()
		f.batches = append(f.batches, ids)
		f.mu.Unlock()
		res := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			res = append(res, map[string]any{"id": id})
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{"resources": res})
	default:
		http.NotFound(w, r)
	}
}

func TestList(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		total      int
		params     assets.ListParams
		wantN      int
		wantLimits []string
		wantAfters []string
	}{
		{
			name: "one page asks for only what it needs", total: 5000,
			params: assets.ListParams{Limit: 30}, wantN: 30,
			wantLimits: []string{"30"}, wantAfters: []string{""},
		},
		{
			name: "limit above one page", total: 5000,
			params: assets.ListParams{Limit: 2500}, wantN: 2500,
			wantLimits: []string{"1000", "1000", "500"}, wantAfters: []string{"", "tok-1000", "tok-2000"},
		},
		{
			name: "limit above the matches stops on the empty page", total: 1200,
			params: assets.ListParams{Limit: 5000}, wantN: 1200,
			wantLimits: []string{"1000", "1000", "1000"}, wantAfters: []string{"", "tok-1000", "tok-1200"},
		},
		{
			name: "all", total: 2100,
			params: assets.ListParams{All: true, Limit: 7}, wantN: 2100,
			wantLimits: []string{"1000", "1000", "1000", "1000"}, wantAfters: []string{"", "tok-1000", "tok-2000", "tok-2100"},
		},
		{
			name: "zero limit is one full page", total: 5000,
			params: assets.ListParams{}, wantN: 1000,
			wantLimits: []string{"1000"}, wantAfters: []string{""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &cursorAPI{t: t, total: tt.total}
			c := falcontest.NewClient(t, api)

			got, err := assets.List(t.Context(), c, tt.params, nil)
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			if len(got.Resources) != tt.wantN || got.Total != int64(tt.total) {
				t.Errorf("List() = %d records, total %d; want %d, total %d", len(got.Resources), got.Total, tt.wantN, tt.total)
			}
			if tt.wantN > 0 && (got.Resources[0].ID != "id-0" || got.Resources[tt.wantN-1].ID != fmt.Sprintf("id-%d", tt.wantN-1)) {
				t.Errorf("records are not in API order: first %s, last %s", got.Resources[0].ID, got.Resources[tt.wantN-1].ID)
			}
			if !slices.Equal(api.limits, tt.wantLimits) {
				t.Errorf("limits = %v, want %v", api.limits, tt.wantLimits)
			}
			if !slices.Equal(api.afters, tt.wantAfters) {
				t.Errorf("after tokens = %v, want %v", api.afters, tt.wantAfters)
			}
			// The API rejects offset together with after, and past 10,000.
			if len(api.offsets) != 0 {
				t.Errorf("sent offset %v, want after only", api.offsets)
			}
			for _, b := range api.batches {
				if len(b) > 100 {
					t.Errorf("entities batch of %d IDs, want at most 100", len(b))
				}
			}
		})
	}
}

func TestList_SendsFilterAndSort(t *testing.T) {
	t.Parallel()
	api := &cursorAPI{t: t, total: 3}
	c := falcontest.NewClient(t, api)

	if _, err := assets.List(t.Context(), c, assets.ListParams{Filter: "cloud_provider:'aws'", Sort: "region", Limit: 3}, nil); err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if api.filter != "cloud_provider:'aws'" || api.sort != "region" {
		t.Errorf("filter, sort = %q, %q; want FILTER, SORT", api.filter, api.sort)
	}
}

func TestList_OnPage(t *testing.T) {
	t.Parallel()
	api := &cursorAPI{t: t, total: 2500}
	c := falcontest.NewClient(t, api)

	var calls []string
	_, err := assets.List(t.Context(), c, assets.ListParams{Limit: 1500}, func(fetched, total int64) error {
		calls = append(calls, fmt.Sprintf("%d/%d", fetched, total))
		return nil
	})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if !slices.Equal(calls, []string{"1000/2500", "1500/2500"}) {
		t.Errorf("onPage calls = %v, want 1000/2500, 1500/2500", calls)
	}

	stop := errors.New("stop")
	api = &cursorAPI{t: t, total: 2500}
	c = falcontest.NewClient(t, api)
	if _, err := assets.List(t.Context(), c, assets.ListParams{All: true}, func(int64, int64) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("List() error = %v, want the onPage error", err)
	}
	if len(api.limits) != 1 || len(api.batches) != 0 {
		t.Errorf("%d queries and %d entities batches after onPage failed, want 1 and 0", len(api.limits), len(api.batches))
	}
}

func TestList_NoTotal(t *testing.T) {
	t.Parallel()
	api := &cursorAPI{t: t, total: 3, noTotal: true}
	c := falcontest.NewClient(t, api)

	got, err := assets.List(t.Context(), c, assets.ListParams{Limit: 10}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got.Resources) != 3 || got.Total != 0 {
		t.Errorf("List() = %d records, total %d; want 3, total 0", len(got.Resources), got.Total)
	}
}

func TestList_EmptySkipsEntities(t *testing.T) {
	t.Parallel()
	api := &cursorAPI{t: t, total: 0}
	c := falcontest.NewClient(t, api)

	got, err := assets.List(t.Context(), c, assets.ListParams{Limit: 10}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if got.Resources == nil || len(got.Resources) != 0 || len(api.batches) != 0 {
		t.Errorf("List() = %#v after %d entities batches, want an empty non-nil slice and none", got.Resources, len(api.batches))
	}
}

// TestList_LaterPageFails checks that a failed page returns an error and
// fetches no entities, rather than returning the pages that did succeed.
func TestList_LaterPageFails(t *testing.T) {
	t.Parallel()
	api := &cursorAPI{t: t, total: 2500, failAfter: "tok-1000"}
	c := falcontest.NewClient(t, api)

	got, err := assets.List(t.Context(), c, assets.ListParams{All: true}, nil)
	if err == nil || !strings.Contains(err.Error(), "CloudSecurityAssetsQueries") {
		t.Fatalf("List() = %d records, error %v; want a CloudSecurityAssetsQueries error", len(got.Resources), err)
	}
	if len(api.batches) != 0 {
		t.Errorf("fetched %d entities batches after a failed page", len(api.batches))
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}))

	_, err := assets.List(t.Context(), c, assets.ListParams{Limit: 10}, nil)
	if err == nil || !strings.Contains(err.Error(), "CloudSecurityAssetsQueries: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}

func TestList_EntitiesAPIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == queryPath {
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a"}})
			return
		}
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}))

	_, err := assets.List(t.Context(), c, assets.ListParams{Limit: 10}, nil)
	if err == nil || !strings.Contains(err.Error(), "CloudSecurityAssetsEntitiesGet: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}
