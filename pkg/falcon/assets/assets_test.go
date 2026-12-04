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
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/assets"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

const (
	queryPath    = "/cloud-security-assets/queries/resources/v1"
	entitiesPath = "/cloud-security-assets/entities/resources/v1"
)

func TestList(t *testing.T) {
	t.Parallel()
	var gotQuery, gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case queryPath:
			gotQuery = r.URL.RawQuery
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a", "b"}})
		case entitiesPath:
			gotIDs = strings.Join(r.URL.Query()["ids"], ",")
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "a", "resource_name": "bucket"}, {"id": "b"}}})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := assets.List(t.Context(), c, assets.ListParams{Filter: "cloud_provider:'aws'", Sort: "region", Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 || got[0].ID != "a" || got[0].ResourceName != "bucket" || got[1].ID != "b" {
		t.Errorf("List() = %v, want assets a, b", got)
	}
	for _, want := range []string{"limit=2", "offset=4", "filter=cloud_provider", "sort=region"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if strings.Contains(gotQuery, "after") {
		t.Errorf("query %q should not send after for a single page", gotQuery)
	}
	if gotIDs != "a,b" {
		t.Errorf("entities ids = %q, want a,b", gotIDs)
	}
}

func TestList_AllFollowsToken(t *testing.T) {
	t.Parallel()
	var afters, limits []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case queryPath:
			q := r.URL.Query()
			if q.Has("offset") {
				t.Errorf("query %q should not send offset with All", r.URL.RawQuery)
			}
			afters = append(afters, q.Get("after"))
			limits = append(limits, q.Get("limit"))
			if q.Get("after") == "" {
				falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a"}, "meta": map[string]any{"next": "tok"}})
				return
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"b"}})
		case entitiesPath:
			var res []map[string]any
			for _, id := range r.URL.Query()["ids"] {
				res = append(res, map[string]any{"id": id})
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": res})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := assets.List(t.Context(), c, assets.ListParams{All: true})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "b" {
		t.Errorf("List() = %v, want assets a, b", got)
	}
	if !slices.Equal(afters, []string{"", "tok"}) {
		t.Errorf("after tokens = %q, want [\"\" tok]", afters)
	}
	if !slices.Equal(limits, []string{"1000", "1000"}) {
		t.Errorf("limits = %q, want the 1000 maximum", limits)
	}
}

func TestList_EmptySkipsEntities(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != queryPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{}})
	}))

	got, err := assets.List(t.Context(), c, assets.ListParams{Limit: 10})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("List() = %#v, want empty non-nil slice", got)
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}))

	_, err := assets.List(t.Context(), c, assets.ListParams{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "query cloud assets: access denied (HTTP 403)") {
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

	_, err := assets.List(t.Context(), c, assets.ListParams{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "get cloud assets: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}
