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

package rtr_test

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
)

const (
	scriptsQueryPath  = "/real-time-response/queries/scripts/v1"
	scriptsGetPath    = "/real-time-response/entities/scripts/v2"
	putFilesQueryPath = "/real-time-response/queries/put-files/v1"
	putFilesGetPath   = "/real-time-response/entities/put-files/v2"
)

// libraryServer serves a scripts or put-files query and entities endpoint.
// pages maps a filter to the pages of IDs the query returns; every page
// reports the total of all IDs for that filter.
type libraryServer struct {
	t         *testing.T
	queryPath string
	getPath   string
	pages     map[string][][]string
	content   string

	mu      sync.Mutex
	queries []url.Values
	gets    [][]string
}

func (s *libraryServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case s.queryPath:
		q := r.URL.Query()
		s.mu.Lock()
		s.queries = append(s.queries, q)
		s.mu.Unlock()
		pages := s.pages[q.Get("filter")]
		total := 0
		for _, p := range pages {
			total += len(p)
		}
		offset, _ := strconv.Atoi(q.Get("offset"))
		var ids []string
		seen := 0
		for _, p := range pages {
			if seen == offset {
				ids = p
				break
			}
			seen += len(p)
		}
		falcontest.WriteJSON(s.t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"total": total, "offset": offset}},
			"resources": ids,
		})
	case s.getPath:
		ids := r.URL.Query()["ids"]
		s.mu.Lock()
		s.gets = append(s.gets, ids)
		s.mu.Unlock()
		var res []map[string]any
		for _, id := range ids {
			if strings.HasPrefix(id, "missing") {
				continue
			}
			res = append(res, map[string]any{"id": id, "name": "n-" + id, "content": s.content})
		}
		falcontest.WriteJSON(s.t, w, http.StatusOK, map[string]any{"resources": res})
	default:
		http.NotFound(w, r)
	}
}

func fileIDs(files []*rtr.LibraryFile) string {
	ids := make([]string, len(files))
	for i, f := range files {
		ids[i] = f.ID
	}
	return strings.Join(ids, ",")
}

func TestListScripts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		params      rtr.ScriptsParams
		pages       map[string][][]string
		wantIDs     string
		wantFilters []string
	}{
		{
			name:        "default view leaves out private scripts",
			pages:       map[string][][]string{"": {{"a", "b"}}},
			wantIDs:     "a,b",
			wantFilters: []string{""},
		},
		{
			name:        "include private runs a second query",
			params:      rtr.ScriptsParams{IncludePrivate: true},
			pages:       map[string][][]string{"": {{"a"}}, "permission_type:'private'": {{"p"}}},
			wantIDs:     "a,p",
			wantFilters: []string{"", "permission_type:'private'"},
		},
		{
			name:   "include private keeps the caller's filter",
			params: rtr.ScriptsParams{LibraryParams: rtr.LibraryParams{Filter: "platform:'windows'"}, IncludePrivate: true},
			pages: map[string][][]string{
				"platform:'windows'": {{"a"}}, "(platform:'windows')+permission_type:'private'": {{"p"}},
			},
			wantIDs:     "a,p",
			wantFilters: []string{"platform:'windows'", "(platform:'windows')+permission_type:'private'"},
		},
		{
			name:        "a filter on permission_type replaces the private query",
			params:      rtr.ScriptsParams{LibraryParams: rtr.LibraryParams{Filter: "permission_type:'group'"}, IncludePrivate: true},
			pages:       map[string][][]string{"permission_type:'group'": {{"g"}}},
			wantIDs:     "g",
			wantFilters: []string{"permission_type:'group'"},
		},
		{
			name:        "permission_type inside a quoted value does not count",
			params:      rtr.ScriptsParams{LibraryParams: rtr.LibraryParams{Filter: "name:'permission_type:x'"}, IncludePrivate: true},
			pages:       map[string][][]string{"name:'permission_type:x'": {{"a"}}},
			wantIDs:     "a",
			wantFilters: []string{"name:'permission_type:x'", "(name:'permission_type:x')+permission_type:'private'"},
		},
		{
			name:        "pages and drops repeated IDs",
			pages:       map[string][][]string{"": {{"a", "b"}, {"b", "c"}}},
			wantIDs:     "a,b,c",
			wantFilters: []string{"", ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := &libraryServer{t: t, queryPath: scriptsQueryPath, getPath: scriptsGetPath, pages: tt.pages, content: "secret"}
			c := falcontest.NewClient(t, s)

			got, err := rtr.ListScripts(t.Context(), c, tt.params)
			if err != nil {
				t.Fatalf("ListScripts() error = %v", err)
			}
			if ids := fileIDs(got); ids != tt.wantIDs {
				t.Errorf("ListScripts() IDs = %s, want %s", ids, tt.wantIDs)
			}
			for _, f := range got {
				if f.Content != "" {
					t.Errorf("script %s has content %q, want it dropped from list output", f.ID, f.Content)
				}
			}
			var filters []string
			for _, q := range s.queries {
				filters = append(filters, q.Get("filter"))
				if q.Get("sort") != "created_timestamp|asc" || q.Get("limit") != "200" {
					t.Errorf("query sort, limit = %q, %q, want created_timestamp|asc, 200", q.Get("sort"), q.Get("limit"))
				}
			}
			if strings.Join(filters, "|") != strings.Join(tt.wantFilters, "|") {
				t.Errorf("query filters = %q, want %q", filters, tt.wantFilters)
			}
		})
	}
}

func TestListScripts_CallerSort(t *testing.T) {
	t.Parallel()
	s := &libraryServer{t: t, queryPath: scriptsQueryPath, getPath: scriptsGetPath, pages: map[string][][]string{"": {{"a"}}}}
	c := falcontest.NewClient(t, s)

	if _, err := rtr.ListScripts(t.Context(), c, rtr.ScriptsParams{LibraryParams: rtr.LibraryParams{Sort: "name|desc"}}); err != nil {
		t.Fatalf("ListScripts() error = %v", err)
	}
	if got := s.queries[0].Get("sort"); got != "name|desc" {
		t.Errorf("sort = %q, want name|desc", got)
	}
}

func TestListScripts_NoMatchesSkipsGet(t *testing.T) {
	t.Parallel()
	s := &libraryServer{t: t, queryPath: scriptsQueryPath, getPath: scriptsGetPath, pages: map[string][][]string{}}
	c := falcontest.NewClient(t, s)

	got, err := rtr.ListScripts(t.Context(), c, rtr.ScriptsParams{})
	if err != nil {
		t.Fatalf("ListScripts() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("ListScripts() = %#v, want an empty non-nil slice", got)
	}
	// A get with no IDs returns the first page of scripts, so it must not be sent.
	if len(s.gets) != 0 {
		t.Errorf("entities requests = %v, want none", s.gets)
	}
}

func TestGetScripts(t *testing.T) {
	t.Parallel()
	s := &libraryServer{t: t, queryPath: scriptsQueryPath, getPath: scriptsGetPath, content: "Get-Process"}
	c := falcontest.NewClient(t, s)

	got, err := rtr.GetScripts(t.Context(), c, []string{"b", "missing-1", "a"})
	if err != nil {
		t.Fatalf("GetScripts() error = %v", err)
	}
	if ids := fileIDs(got); ids != "b,a" {
		t.Errorf("GetScripts() IDs = %s, want b,a (request order, unknown dropped)", ids)
	}
	if got[0].Content != "Get-Process" {
		t.Errorf("content = %q, want it kept by GetScripts", got[0].Content)
	}
}

func TestListPutFiles(t *testing.T) {
	t.Parallel()
	s := &libraryServer{
		t: t, queryPath: putFilesQueryPath, getPath: putFilesGetPath,
		pages: map[string][][]string{"sha256:'x'": {{"f1", "f2"}, {"f2"}}}, content: "binary",
	}
	c := falcontest.NewClient(t, s)

	got, err := rtr.ListPutFiles(t.Context(), c, rtr.LibraryParams{Filter: "sha256:'x'"})
	if err != nil {
		t.Fatalf("ListPutFiles() error = %v", err)
	}
	if ids := fileIDs(got); ids != "f1,f2" {
		t.Errorf("ListPutFiles() IDs = %s, want f1,f2", ids)
	}
	for _, f := range got {
		if f.Content != "" {
			t.Errorf("put-file %s has content, want metadata only", f.ID)
		}
	}
	if q := s.queries[0]; q.Get("sort") != "created_timestamp|asc" || q.Get("filter") != "sha256:'x'" {
		t.Errorf("query = %v, want the pinned sort and the caller's filter", q)
	}
}

func TestGetPutFiles_DropsContent(t *testing.T) {
	t.Parallel()
	s := &libraryServer{t: t, queryPath: putFilesQueryPath, getPath: putFilesGetPath, content: "binary"}
	c := falcontest.NewClient(t, s)

	got, err := rtr.GetPutFiles(t.Context(), c, []string{"f1"})
	if err != nil {
		t.Fatalf("GetPutFiles() error = %v", err)
	}
	if len(got) != 1 || got[0].Content != "" {
		t.Errorf("GetPutFiles() = %+v, want one put-file without content", got)
	}
}

// TestLibrary_PastTheWindow checks that a library with more files than the
// queries can page to fails after the first page, before any request past
// offset+limit 10,000 (which the API answers with HTTP 500).
func TestLibrary_PastTheWindow(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var queries []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != putFilesQueryPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		mu.Lock()
		queries = append(queries, q.Get("limit")+"@"+q.Get("offset"))
		mu.Unlock()
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"total": 10001}},
			"resources": []string{"f1", "f2"},
		})
	}))

	_, err := rtr.ListPutFiles(t.Context(), c, rtr.LibraryParams{})
	var depth *falcon.DepthError
	if !errors.As(err, &depth) || depth.Depth != rtr.MaxLibraryDepth || depth.Total != 10001 {
		t.Fatalf("ListPutFiles() error = %v, want a *falcon.DepthError for 10001 of 10000", err)
	}
	if strings.Join(queries, ",") != "200@0" {
		t.Errorf("queries (limit@offset) = %v, want one", queries)
	}
}

func TestLibrary_ForbiddenNamesScope(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, forbidden)
	}))

	_, err := rtr.ListScripts(t.Context(), c, rtr.ScriptsParams{})
	if err == nil || !strings.Contains(err.Error(), string(falcon.ScopeRTRAdminWrite)) {
		t.Errorf("ListScripts() error = %v, want the admin scope hint", err)
	}
	_, err = rtr.GetPutFiles(t.Context(), c, []string{"f1"})
	if err == nil || !strings.Contains(err.Error(), string(falcon.ScopeRTRAdminWrite)) {
		t.Errorf("GetPutFiles() error = %v, want the admin scope hint", err)
	}
}
