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

package kubernetes_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/kubernetes"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// listCase runs one List function and returns the IDs of what it got.
type listCase struct {
	name      string
	path      string
	idField   string
	operation string
	maxPage   int
	list      func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, int64, error)
}

func ids[T any](got []T, total int64, err error, id func(T) *string) ([]string, int64, error) {
	out := make([]string, 0, len(got))
	for _, r := range got {
		out = append(out, falcon.Deref(id(r)))
	}
	if got == nil {
		out = nil
	}
	return out, total, err
}

func listCases() []listCase {
	return []listCase{
		{
			name: "clusters", path: "/container-security/combined/clusters/v1", idField: "cluster_id", operation: "ClusterCombined", maxPage: 200,
			list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, int64, error) {
				got, total, err := kubernetes.ListClusters(ctx, c, p, nil)
				return ids(got, total, err, func(r *models.ModelsCluster) *string { return r.ClusterID })
			},
		},
		{
			name: "containers", path: "/container-security/combined/containers/v1", idField: "container_id", operation: "ContainerCombined", maxPage: 200,
			list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, int64, error) {
				got, total, err := kubernetes.ListContainers(ctx, c, p, nil)
				return ids(got, total, err, func(r *models.ModelsContainer) *string { return r.ContainerID })
			},
		},
		{
			name: "images", path: "/container-security/combined/images/detail/v1", idField: "digest", operation: "CombinedImageDetail", maxPage: 100,
			list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, int64, error) {
				got, total, err := kubernetes.ListImages(ctx, c, p, nil)
				return ids(got, total, err, func(r *models.ModelsAPICustomerAndImage) *string { return r.Digest })
			},
		},
		{
			name: "detections", path: "/container-security/combined/detections/v1", idField: "detection_id", operation: "list container detections", maxPage: 100,
			list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, int64, error) {
				got, total, err := kubernetes.ListDetections(ctx, c, kubernetes.DetectionsListParams{ListParams: p}, nil)
				return ids(got, total, err, func(r *models.ModelsAPICombinedDetections) *string { return r.DetectionID })
			},
		},
	}
}

// pagedAPI serves total results by offset and limit and records each query.
// With pageTotal it reports the size of the page as the total, as the
// detections endpoint does live.
type pagedAPI struct {
	total     int
	idField   string
	pageTotal bool

	mu      sync.Mutex
	queries []url.Values
}

func (p *pagedAPI) handler(t *testing.T, path string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != path {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		q := r.URL.Query()
		p.mu.Lock()
		p.queries = append(p.queries, q)
		p.mu.Unlock()
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		page := []map[string]any{}
		for i := offset; i < min(offset+limit, p.total); i++ {
			page = append(page, map[string]any{p.idField: fmt.Sprintf("r-%d", i)})
		}
		total := p.total
		if p.pageTotal {
			total = len(page)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": page,
			"meta":      map[string]any{"pagination": map[string]any{"total": total}},
		})
	})
}

func (p *pagedAPI) limits() []string {
	var out []string
	for _, q := range p.queries {
		out = append(out, q.Get("limit"))
	}
	return out
}

func TestList_RequestSizes(t *testing.T) {
	t.Parallel()
	for _, tc := range listCases() {
		mp := tc.maxPage
		tests := []struct {
			name       string
			params     kubernetes.ListParams
			total      int
			wantN      int
			wantLimits []string
		}{
			{name: "limit under one page", params: kubernetes.ListParams{Limit: 30}, total: 5000, wantN: 30, wantLimits: []string{"30"}},
			{name: "limit over one page asks only for the rest", params: kubernetes.ListParams{Limit: int64(mp) + 50}, total: 5000, wantN: mp + 50, wantLimits: []string{strconv.Itoa(mp), "50"}},
			{name: "all", params: kubernetes.ListParams{All: true}, total: mp + 10, wantN: mp + 10},
			{name: "limit over the total", params: kubernetes.ListParams{Limit: 5000}, total: 12, wantN: 12, wantLimits: []string{strconv.Itoa(mp)}},
		}
		for _, tt := range tests {
			t.Run(tc.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				api := &pagedAPI{total: tt.total, idField: tc.idField, pageTotal: tc.name == "detections"}
				c := falcontest.NewClient(t, api.handler(t, tc.path))
				got, _, err := tc.list(t.Context(), c, tt.params)
				if err != nil {
					t.Fatalf("list error = %v", err)
				}
				if len(got) != tt.wantN || got[0] != "r-0" || got[len(got)-1] != fmt.Sprintf("r-%d", tt.wantN-1) {
					t.Errorf("list = %d results, want %d in order", len(got), tt.wantN)
				}
				if tt.wantLimits != nil && !slices.Equal(api.limits(), tt.wantLimits) {
					t.Errorf("request limits = %v, want %v", api.limits(), tt.wantLimits)
				}
			})
		}
	}
}

func TestList_SendsTheFilter(t *testing.T) {
	t.Parallel()
	for _, tc := range listCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api := &pagedAPI{idField: tc.idField}
			c := falcontest.NewClient(t, api.handler(t, tc.path))
			got, _, err := tc.list(t.Context(), c, kubernetes.ListParams{Filter: "cloud:'aws'", Limit: 5})
			if err != nil || got == nil || len(got) != 0 {
				t.Fatalf("list = %#v, %v; want an empty non-nil slice", got, err)
			}
			if v := api.queries[0].Get("filter"); v != "cloud:'aws'" {
				t.Errorf("filter = %q, want cloud:'aws'", v)
			}
		})
	}
}

// TestList_Totals checks the total each function returns. The detections
// endpoint reports the page size as the total, so ListDetections reports 0.
func TestList_Totals(t *testing.T) {
	t.Parallel()
	for _, tc := range listCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api := &pagedAPI{total: 500, idField: tc.idField, pageTotal: tc.name == "detections"}
			c := falcontest.NewClient(t, api.handler(t, tc.path))
			_, total, err := tc.list(t.Context(), c, kubernetes.ListParams{Limit: 5})
			want := int64(500)
			if tc.name == "detections" {
				want = 0
			}
			if err != nil || total != want {
				t.Errorf("list total = %d, %v; want %d", total, err, want)
			}
		})
	}
}

// TestListDetections_PageTotalDoesNotEndTheWalk checks that the page-sized
// total the detections endpoint reports does not stop --all after the first
// page: the walk goes on to the short page.
func TestListDetections_PageTotalDoesNotEndTheWalk(t *testing.T) {
	t.Parallel()
	api := &pagedAPI{total: 250, idField: "detection_id", pageTotal: true}
	c := falcontest.NewClient(t, api.handler(t, "/container-security/combined/detections/v1"))
	got, _, err := kubernetes.ListDetections(t.Context(), c, kubernetes.DetectionsListParams{ListParams: kubernetes.ListParams{All: true}}, nil)
	if err != nil || len(got) != 250 {
		t.Fatalf("ListDetections() = %d, %v; want all 250", len(got), err)
	}
	if want := []string{"100", "100", "100"}; !slices.Equal(api.limits(), want) {
		t.Errorf("request limits = %v, want %v", api.limits(), want)
	}
}

// TestList_PastTheWindow checks the 10000 window. With a total, a walk that
// needs more fails after the first request, with no results. Detections has
// no total, so it walks to the window and returns what it got with
// ErrMaxOffset, and never asks past it.
func TestList_PastTheWindow(t *testing.T) {
	t.Parallel()
	for _, tc := range listCases() {
		for _, p := range []kubernetes.ListParams{{All: true}, {Limit: 10001}} {
			t.Run(fmt.Sprintf("%s/%+v", tc.name, p), func(t *testing.T) {
				t.Parallel()
				detections := tc.name == "detections"
				api := &pagedAPI{total: 20000, idField: tc.idField, pageTotal: detections}
				c := falcontest.NewClient(t, api.handler(t, tc.path))
				got, _, err := tc.list(t.Context(), c, p)
				if detections {
					if !errors.Is(err, falcon.ErrMaxOffset) || len(got) != 10000 {
						t.Fatalf("list = %d results, %v; want 10000 and ErrMaxOffset", len(got), err)
					}
					last := api.queries[len(api.queries)-1]
					if off, _ := strconv.Atoi(last.Get("offset")); off >= 10000 {
						t.Errorf("last offset = %d, want below 10000", off)
					}
					return
				}
				depth, ok := errors.AsType[*falcon.DepthError](err)
				if !ok || depth.Depth != 10000 || depth.Total != 20000 {
					t.Fatalf("list error = %v, want *falcon.DepthError{10000, 20000}", err)
				}
				if got != nil || len(api.queries) != 1 {
					t.Errorf("list = %d results after %d requests, want none after 1", len(got), len(api.queries))
				}
			})
		}
	}
}

func TestList_ZeroOffset(t *testing.T) {
	t.Parallel()
	for _, tc := range listCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api := &pagedAPI{idField: tc.idField}
			c := falcontest.NewClient(t, api.handler(t, tc.path))
			if _, _, err := tc.list(t.Context(), c, kubernetes.ListParams{Limit: 25}); err != nil {
				t.Fatalf("list error = %v", err)
			}
			_, sent := api.queries[0]["offset"]
			if wantSent := tc.name == "detections"; sent != wantSent {
				t.Errorf("offset sent = %t, want %t (query %v)", sent, wantSent, api.queries[0])
			}
			if _, ok := api.queries[0]["filter"]; ok {
				t.Errorf("empty filter sent: %v", api.queries[0])
			}
		})
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	for _, tc := range listCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
			}))

			_, _, err := tc.list(t.Context(), c, kubernetes.ListParams{Limit: 10})
			if err == nil || !strings.Contains(err.Error(), tc.operation+": access denied (HTTP 403)") {
				t.Fatalf("list error = %v, want a 403 access denied message for %s", err, tc.operation)
			}
		})
	}
}

func TestListDetections_Sort(t *testing.T) {
	t.Parallel()
	api := &pagedAPI{idField: "detection_id"}
	c := falcontest.NewClient(t, api.handler(t, "/container-security/combined/detections/v1"))
	if _, _, err := kubernetes.ListDetections(t.Context(), c, kubernetes.DetectionsListParams{
		ListParams: kubernetes.ListParams{Limit: 10},
		Sort:       "last_detected.desc",
	}, nil); err != nil {
		t.Fatalf("ListDetections() error = %v", err)
	}
	if got := api.queries[0].Get("sort"); got != "last_detected.desc" {
		t.Errorf("sort = %q, want last_detected.desc", got)
	}
}
