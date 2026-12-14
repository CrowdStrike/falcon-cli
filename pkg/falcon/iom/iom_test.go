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

package iom_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/iom"
)

const (
	queryPath    = "/cloud-security-evaluations/queries/ioms/v1"
	entitiesPath = "/cloud-security-evaluations/entities/ioms/v1"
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
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "a"}, {"id": "b"}}})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := iom.List(t.Context(), c, iom.ListParams{Filter: "severity:'high'", Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "b" {
		t.Errorf("List() = %v, want findings a, b", got)
	}
	for _, want := range []string{"limit=2", "offset=4", "filter=severity"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if gotIDs != "a,b" {
		t.Errorf("entities ids = %q, want a,b", gotIDs)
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

	got, err := iom.List(t.Context(), c, iom.ListParams{Limit: 10})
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

	_, err := iom.List(t.Context(), c, iom.ListParams{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}

// tokenPagedIOMs serves the ID query in two pages linked by an after token.
// With failSecond, the second page returns HTTP 500.
func tokenPagedIOMs(t *testing.T, failSecond bool) (http.Handler, *[]url.Values, *[][]string) {
	var queries []url.Values
	var batches [][]string
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case queryPath:
			q := r.URL.Query()
			queries = append(queries, q)
			switch q.Get("after") {
			case "":
				falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a", "b"}, "meta": map[string]any{"next": "tok-2"}})
			case "tok-2":
				if failSecond {
					falcontest.WriteJSON(t, w, http.StatusInternalServerError, map[string]any{"errors": []any{}})
					return
				}
				falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"c"}})
			}
		case entitiesPath:
			ids := r.URL.Query()["ids"]
			batches = append(batches, ids)
			res := make([]map[string]any, 0, len(ids))
			for _, id := range ids {
				res = append(res, map[string]any{"id": id})
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": res})
		default:
			http.NotFound(w, r)
		}
	}), &queries, &batches
}

func TestList_AllFollowsToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		limit     int64
		wantLimit string
	}{
		{name: "explicit page size", limit: 2, wantLimit: "2"},
		{name: "zero uses the API maximum", limit: 0, wantLimit: "1000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, queries, batches := tokenPagedIOMs(t, false)
			c := falcontest.NewClient(t, h)

			got, err := iom.List(t.Context(), c, iom.ListParams{All: true, Limit: tt.limit, Offset: 7})
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			if len(got) != 3 || got[0].ID != "a" || got[2].ID != "c" {
				t.Errorf("List() = %v, want findings a, b, c", got)
			}
			var afters []string
			for _, q := range *queries {
				afters = append(afters, q.Get("after"))
				if q.Get("limit") != tt.wantLimit {
					t.Errorf("limit = %q, want %q", q.Get("limit"), tt.wantLimit)
				}
				if q.Has("offset") {
					t.Errorf("query %v sent offset with All", q)
				}
			}
			if !slices.Equal(afters, []string{"", "tok-2"}) {
				t.Errorf("after tokens = %q, want [\"\" tok-2]", afters)
			}
			if len(*batches) != 1 || !slices.Equal((*batches)[0], []string{"a", "b", "c"}) {
				t.Errorf("entity batches = %q, want one batch of a, b, c", *batches)
			}
		})
	}
}

// TestList_AllLaterPageFails checks that a failed page returns an error and
// fetches no entities, rather than returning the pages that did succeed.
func TestList_AllLaterPageFails(t *testing.T) {
	t.Parallel()
	h, _, batches := tokenPagedIOMs(t, true)
	c := falcontest.NewClient(t, h)

	got, err := iom.List(t.Context(), c, iom.ListParams{All: true, Limit: 2})
	if err == nil {
		t.Fatalf("List() = %v, want an error", got)
	}
	if len(*batches) != 0 {
		t.Errorf("fetched entities %q after a failed page", *batches)
	}
}
