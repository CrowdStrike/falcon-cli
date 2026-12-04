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
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/kubernetes"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

// listCase runs one List function and returns the IDs of what it got.
type listCase struct {
	name      string
	path      string
	idField   string
	operation string
	list      func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, error)
}

func listCases() []listCase {
	return []listCase{
		{
			name: "clusters", path: "/container-security/combined/clusters/v1", idField: "cluster_id", operation: "ClusterCombined",
			list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, error) {
				got, err := kubernetes.ListClusters(ctx, c, p)
				ids := make([]string, 0, len(got))
				for _, r := range got {
					ids = append(ids, falcon.Deref(r.ClusterID))
				}
				return ids, err
			},
		},
		{
			name: "containers", path: "/container-security/combined/containers/v1", idField: "container_id", operation: "ContainerCombined",
			list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, error) {
				got, err := kubernetes.ListContainers(ctx, c, p)
				ids := make([]string, 0, len(got))
				for _, r := range got {
					ids = append(ids, falcon.Deref(r.ContainerID))
				}
				return ids, err
			},
		},
		{
			name: "images", path: "/container-security/combined/images/detail/v1", idField: "digest", operation: "CombinedImageDetail",
			list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, error) {
				got, err := kubernetes.ListImages(ctx, c, p)
				ids := make([]string, 0, len(got))
				for _, r := range got {
					ids = append(ids, falcon.Deref(r.Digest))
				}
				return ids, err
			},
		},
		{
			name: "detections", path: "/container-security/combined/detections/v1", idField: "detection_id", operation: "list container detections",
			list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams) ([]string, error) {
				got, err := kubernetes.ListDetections(ctx, c, kubernetes.DetectionsListParams{ListParams: p})
				ids := make([]string, 0, len(got))
				for _, r := range got {
					ids = append(ids, falcon.Deref(r.DetectionID))
				}
				return ids, err
			},
		},
	}
}

func TestList(t *testing.T) {
	t.Parallel()
	for _, tc := range listCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var gotQuery url.Values
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != tc.path {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				gotQuery = r.URL.Query()
				falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
					"resources": []map[string]any{{tc.idField: "a"}, {tc.idField: "b"}},
				})
			}))

			got, err := tc.list(t.Context(), c, kubernetes.ListParams{Filter: "cloud:'aws'", Limit: 2, Offset: 4})
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			if strings.Join(got, ",") != "a,b" {
				t.Errorf("list = %v, want a, b", got)
			}
			for k, want := range map[string]string{"limit": "2", "offset": "4", "filter": "cloud:'aws'"} {
				if v := gotQuery.Get(k); v != want {
					t.Errorf("query %s = %q, want %q", k, v, want)
				}
			}
		})
	}
}

// TestList_ZeroOffset pins which endpoints send offset=0: the cluster,
// container and image requests leave it out, the detections request sends it.
func TestList_ZeroOffset(t *testing.T) {
	t.Parallel()
	for _, tc := range listCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var gotQuery url.Values
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotQuery = r.URL.Query()
				falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
			}))

			if _, err := tc.list(t.Context(), c, kubernetes.ListParams{Limit: 25}); err != nil {
				t.Fatalf("list error = %v", err)
			}
			_, sent := gotQuery["offset"]
			if wantSent := tc.name == "detections"; sent != wantSent {
				t.Errorf("offset sent = %t, want %t (query %v)", sent, wantSent, gotQuery)
			}
			if _, ok := gotQuery["filter"]; ok {
				t.Errorf("empty filter sent: %v", gotQuery)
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

			_, err := tc.list(t.Context(), c, kubernetes.ListParams{Limit: 10})
			if err == nil || !strings.Contains(err.Error(), tc.operation+": access denied (HTTP 403)") {
				t.Fatalf("list error = %v, want a 403 access denied message for %s", err, tc.operation)
			}
			if errors.Is(err, falcon.ErrMaxOffset) {
				t.Errorf("list error = %v, should not be ErrMaxOffset", err)
			}
		})
	}
}

func TestListClusters_MaxOffset(t *testing.T) {
	t.Parallel()
	var requests atomic.Int64
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		q := r.URL.Query()
		if q.Get("limit") != "200" {
			t.Errorf("limit = %q, want the API maximum 200", q.Get("limit"))
		}
		page := make([]map[string]any, 200)
		for i := range page {
			page[i] = map[string]any{"cluster_id": "c"}
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": page,
			"meta":      map[string]any{"pagination": map[string]any{"total": 20000}},
		})
	}))

	got, err := kubernetes.ListClusters(t.Context(), c, kubernetes.ListParams{All: true})
	if !errors.Is(err, falcon.ErrMaxOffset) {
		t.Fatalf("ListClusters() error = %v, want ErrMaxOffset", err)
	}
	if err.Error() != "reached the deepest offset this API can page to (10000)" {
		t.Errorf("ListClusters() error = %q, want the unwrapped ErrMaxOffset message", err)
	}
	if len(got) != 10000 {
		t.Errorf("ListClusters() returned %d clusters, want the 10000 fetched before the limit", len(got))
	}
	if n := requests.Load(); n != 50 {
		t.Errorf("made %d requests, want 50", n)
	}
}

func TestListDetections_Sort(t *testing.T) {
	t.Parallel()
	var gotSort string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSort = r.URL.Query().Get("sort")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
	}))

	if _, err := kubernetes.ListDetections(t.Context(), c, kubernetes.DetectionsListParams{
		ListParams: kubernetes.ListParams{Limit: 10},
		Sort:       "last_detected.desc",
	}); err != nil {
		t.Fatalf("ListDetections() error = %v", err)
	}
	if gotSort != "last_detected.desc" {
		t.Errorf("sort = %q, want last_detected.desc", gotSort)
	}
}
