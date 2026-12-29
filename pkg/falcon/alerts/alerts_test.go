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

package alerts_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

const (
	combinedPath  = "/alerts/combined/alerts/v1"
	queryPath     = "/alerts/queries/alerts/v2"
	entitiesPath  = "/alerts/entities/alerts/v2"
	updatePath    = "/alerts/entities/alerts/v3"
	aggregatePath = "/alerts/aggregates/alerts/v2"
)

type combinedBody struct {
	After  string `json:"after"`
	Filter string `json:"filter"`
	Limit  int64  `json:"limit"`
	Sort   string `json:"sort"`
}

func alertsJSON(ids ...string) []map[string]any {
	out := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		out = append(out, map[string]any{"composite_id": id, "product": "epp"})
	}
	return out
}

func combinedPage(next string, total int, ids ...string) map[string]any {
	return map[string]any{
		"meta":      map[string]any{"pagination": map[string]any{"after": next, "total": total}},
		"resources": alertsJSON(ids...),
	}
}

func TestJoinFilters(t *testing.T) {
	t.Parallel()
	tests := []struct {
		parts []string
		want  string
	}{
		{nil, ""},
		{[]string{"", ""}, ""},
		{[]string{"product:'epp'"}, "product:'epp'"},
		{[]string{"a:'1'", "", "b:'2'"}, "a:'1'+b:'2'"},
		{[]string{"a:'1',b:'2'", "c:'3'"}, "(a:'1',b:'2')+c:'3'"},
		{[]string{"product:['epp','idp']", "c:'3'"}, "product:['epp','idp']+c:'3'"},
		{[]string{"name:'x,y'", "c:'3'"}, "name:'x,y'+c:'3'"},
		{[]string{"(a:'1',b:'2')", "c:'3'"}, "(a:'1',b:'2')+c:'3'"},
	}
	for _, tt := range tests {
		if got := alerts.JoinFilters(tt.parts...); got != tt.want {
			t.Errorf("JoinFilters(%q) = %q, want %q", tt.parts, got, tt.want)
		}
	}
}

func TestList_SinglePageHidesHiddenAlerts(t *testing.T) {
	t.Parallel()
	var got combinedBody
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != combinedPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		falcontest.WriteJSON(t, w, http.StatusOK, combinedPage("next-token", 42, "a", "b"))
	}))

	res, err := alerts.List(t.Context(), c, alerts.ListParams{Filter: "product:'epp'", Sort: "created_timestamp|asc", Limit: 2}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(res.Alerts) != 2 || res.Total != 42 {
		t.Errorf("List() = %d alerts, total %d; want 2, 42", len(res.Alerts), res.Total)
	}
	want := combinedBody{Filter: "product:'epp'+show_in_ui:true", Limit: 2, Sort: "created_timestamp|asc"}
	if got != want {
		t.Errorf("request body = %+v, want %+v", got, want)
	}
}

func TestList_IncludeHiddenSendsFilterUnchanged(t *testing.T) {
	t.Parallel()
	var got combinedBody
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		falcontest.WriteJSON(t, w, http.StatusOK, combinedPage("", 0))
	}))

	res, err := alerts.List(t.Context(), c, alerts.ListParams{IncludeHidden: true}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if res.Alerts == nil {
		t.Error("List() Alerts = nil, want empty non-nil slice")
	}
	if got.Filter != "" || got.Limit != alerts.MaxPageSize {
		t.Errorf("request body = %+v, want no filter and limit %d", got, alerts.MaxPageSize)
	}
}

// fullPages serves the combined endpoint with total matches: every page is
// as large as the request asks for, and has a cursor until total is reached.
// It records the limit and cursor of each request.
type fullPages struct {
	total  int
	limits []int64
	afters []string
}

func (f *fullPages) ServeHTTP(t *testing.T, w http.ResponseWriter, r *http.Request) {
	var b combinedBody
	_ = json.NewDecoder(r.Body).Decode(&b)
	f.limits = append(f.limits, b.Limit)
	f.afters = append(f.afters, b.After)
	start := 0
	if b.After != "" {
		_, _ = fmt.Sscanf(b.After, "at-%d", &start)
	}
	n := min(int(b.Limit), f.total-start)
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("a%d", start+i)
	}
	next := ""
	if start+n < f.total {
		next = fmt.Sprintf("at-%d", start+n)
	}
	falcontest.WriteJSON(t, w, http.StatusOK, combinedPage(next, f.total, ids...))
}

func TestList_LimitPagesForTheCaller(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		params     alerts.ListParams
		total      int
		wantAlerts int
		wantLimits []int64
	}{
		{name: "small limit is one small request", params: alerts.ListParams{Limit: 5}, total: 50000, wantAlerts: 5, wantLimits: []int64{5}},
		{name: "limit of one page", params: alerts.ListParams{Limit: 1000}, total: 50000, wantAlerts: 1000, wantLimits: []int64{1000}},
		{name: "limit over one page asks only for the rest", params: alerts.ListParams{Limit: 2500}, total: 50000, wantAlerts: 2500, wantLimits: []int64{1000, 1000, 500}},
		{name: "limit over the total stops at the last page", params: alerts.ListParams{Limit: 5000}, total: 1200, wantAlerts: 1200, wantLimits: []int64{1000, 1000}},
		{name: "all walks every page", params: alerts.ListParams{All: true}, total: 2100, wantAlerts: 2100, wantLimits: []int64{1000, 1000, 1000}},
		{name: "all overrides limit", params: alerts.ListParams{All: true, Limit: 5}, total: 1500, wantAlerts: 1500, wantLimits: []int64{1000, 1000}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &fullPages{total: tt.total}
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { api.ServeHTTP(t, w, r) }))
			var lastFetched, lastTotal int64
			res, err := alerts.List(t.Context(), c, tt.params, func(fetched, total int64) error { lastFetched, lastTotal = fetched, total; return nil })
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			if len(res.Alerts) != tt.wantAlerts || res.Total != int64(tt.total) {
				t.Errorf("List() = %d alerts, total %d; want %d, %d", len(res.Alerts), res.Total, tt.wantAlerts, tt.total)
			}
			if fmt.Sprint(api.limits) != fmt.Sprint(tt.wantLimits) {
				t.Errorf("request limits = %v, want %v", api.limits, tt.wantLimits)
			}
			if api.afters[0] != "" {
				t.Errorf("first request after = %q, want none", api.afters[0])
			}
			if lastFetched != int64(tt.wantAlerts) || lastTotal != int64(tt.total) {
				t.Errorf("last progress = %d of %d, want %d of %d", lastFetched, lastTotal, tt.wantAlerts, tt.total)
			}
		})
	}
}

func TestList_QueryUsesOffsetEndpoint(t *testing.T) {
	t.Parallel()
	var gotQuery string
	var gotIDs []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case queryPath:
			gotQuery = r.URL.RawQuery
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"meta":      map[string]any{"pagination": map[string]any{"total": 2}},
				"resources": []string{"a", "b"},
			})
		case entitiesPath:
			var b struct {
				CompositeIDs []string `json:"composite_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			gotIDs = b.CompositeIDs
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": alertsJSON(b.CompositeIDs...)})
		default:
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
	}))

	res, err := alerts.List(t.Context(), c, alerts.ListParams{Query: "mimikatz", Filter: "product:'epp'", Limit: 50}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(res.Alerts) != 2 || res.Total != 2 {
		t.Errorf("List() = %d alerts, total %d; want 2, 2", len(res.Alerts), res.Total)
	}
	for _, want := range []string{"q=mimikatz", "include_hidden=false", "limit=50", "offset=0", "filter=product"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if strings.Join(gotIDs, ",") != "a,b" {
		t.Errorf("entities ids = %v, want a,b", gotIDs)
	}
}

func TestList_QueryStopsAtLimitOrWindow(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		params      alerts.ListParams
		wantAlerts  int64
		wantDepth   bool // a *falcon.DepthError after the first query, no alerts
		wantQueries int
	}{
		{name: "limit under the window", params: alerts.ListParams{Query: "x", Limit: 2500}, wantAlerts: 2500, wantQueries: 3},
		{name: "limit at the window", params: alerts.ListParams{Query: "x", Limit: 10000}, wantAlerts: 10000, wantQueries: 10},
		{name: "limit over the window", params: alerts.ListParams{Query: "x", Limit: 20000}, wantDepth: true, wantQueries: 1},
		{name: "all", params: alerts.ListParams{Query: "x", All: true}, wantDepth: true, wantQueries: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			queries := 0
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case queryPath:
					mu.Lock()
					queries++
					mu.Unlock()
					var limit int
					_, _ = fmt.Sscanf(r.URL.Query().Get("limit"), "%d", &limit)
					ids := make([]string, limit)
					for i := range ids {
						ids[i] = fmt.Sprintf("%s-%d", r.URL.Query().Get("offset"), i)
					}
					falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
						"meta":      map[string]any{"pagination": map[string]any{"total": 50000}},
						"resources": ids,
					})
				case entitiesPath:
					var b struct {
						CompositeIDs []string `json:"composite_ids"`
					}
					_ = json.NewDecoder(r.Body).Decode(&b)
					falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": alertsJSON(b.CompositeIDs...)})
				}
			}))

			res, err := alerts.List(t.Context(), c, tt.params, nil)
			if tt.wantDepth {
				if depth, ok := errors.AsType[*falcon.DepthError](err); !ok || depth.Total != 50000 || res != nil {
					t.Fatalf("List() = %v, %v; want nil and a *falcon.DepthError with the total", res, err)
				}
			} else {
				if err != nil {
					t.Fatalf("List() error = %v", err)
				}
				if int64(len(res.Alerts)) != tt.wantAlerts || res.Total != 50000 {
					t.Errorf("List() = %d alerts, total %d; want %d, 50000", len(res.Alerts), res.Total, tt.wantAlerts)
				}
			}
			if queries != tt.wantQueries {
				t.Errorf("query requests = %d, want %d", queries, tt.wantQueries)
			}
		})
	}
}

func TestList_OnPageErrorStopsTheWalk(t *testing.T) {
	t.Parallel()
	stop := errors.New("stop")
	for _, query := range []string{"", "x"} {
		t.Run("query="+query, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			paths := []string{}
			api := &fullPages{total: 50000}
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				if r.URL.Path == queryPath {
					falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
						"meta":      map[string]any{"pagination": map[string]any{"total": 50000}},
						"resources": []string{"a", "b"},
					})
					return
				}
				api.ServeHTTP(t, w, r)
			}))

			res, err := alerts.List(t.Context(), c, alerts.ListParams{Query: query, Limit: 5000}, func(int64, int64) error { return stop })
			if !errors.Is(err, stop) || res != nil {
				t.Fatalf("List() = %v, %v; want nil and the onPage error unchanged", res, err)
			}
			if len(paths) != 1 {
				t.Errorf("requests = %v, want only the first page: no more pages and no alert details", paths)
			}
		})
	}
}

func TestGet_BatchesAtAPILimit(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var sizes []int
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			CompositeIDs []string `json:"composite_ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		sizes = append(sizes, len(b.CompositeIDs))
		mu.Unlock()
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": alertsJSON(b.CompositeIDs...)})
	}))

	ids := make([]string, 2500)
	for i := range ids {
		ids[i] = fmt.Sprint(i)
	}
	got, err := alerts.Get(t.Context(), c, ids, false)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if len(got) != 2500 || got[0].CompositeID == nil || *got[0].CompositeID != "0" || *got[2499].CompositeID != "2499" {
		t.Errorf("Get() returned %d alerts, want 2500 in input order", len(got))
	}
	total := 0
	for _, s := range sizes {
		if s > alerts.MaxIDsPerRequest {
			t.Errorf("batch of %d IDs exceeds %d", s, alerts.MaxIDsPerRequest)
		}
		total += s
	}
	if len(sizes) != 3 || total != 2500 {
		t.Errorf("batch sizes = %v, want 3 batches totalling 2500", sizes)
	}
}

func TestGet_EmptySendsNothing(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to %s", r.URL.Path)
	}))
	got, err := alerts.Get(t.Context(), c, nil, false)
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("Get(nil) = %v, %v; want empty non-nil slice", got, err)
	}
}

func TestUpdate_SendsActions(t *testing.T) {
	t.Parallel()
	type action struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	var got struct {
		CompositeIDs     []string `json:"composite_ids"`
		ActionParameters []action `json:"action_parameters"`
	}
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.URL.Path != updatePath {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"meta": map[string]any{"writes": map[string]any{"resources_affected": 2}}})
	}))

	status, comment, who := "closed", "false positive", "analyst@example.com"
	n, err := alerts.Update(t.Context(), c, []string{"a", "b"}, alerts.UpdateParams{
		Status:   &status,
		AssignTo: &who,
		AddTags:  []string{"fp"},
		Comment:  &comment,
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if n != 2 {
		t.Errorf("Update() affected = %d, want 2", n)
	}
	want := []action{
		{"assign_to_user_id", who},
		{"update_status", "closed"},
		{"add_tag", "fp"},
		{"append_comment", comment},
	}
	if fmt.Sprint(got.ActionParameters) != fmt.Sprint(want) {
		t.Errorf("actions = %v, want %v", got.ActionParameters, want)
	}
	if strings.Join(got.CompositeIDs, ",") != "a,b" {
		t.Errorf("composite_ids = %v, want a,b", got.CompositeIDs)
	}
}

func TestUpdate_ValidatesBeforeSending(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to %s", r.URL.Path)
	}))
	bad := "done"
	long := strings.Repeat("x", 1025)
	for name, p := range map[string]alerts.UpdateParams{
		"no changes":   {},
		"bad status":   {Status: &bad},
		"long comment": {Comment: &long},
	} {
		if _, err := alerts.Update(t.Context(), c, []string{"a"}, p); err == nil {
			t.Errorf("%s: Update() error = nil, want an error", name)
		}
	}
	status := "closed"
	if _, err := alerts.Update(t.Context(), c, nil, alerts.UpdateParams{Status: &status}); err == nil {
		t.Error("no IDs: Update() error = nil, want an error")
	}
}

func TestAggregate(t *testing.T) {
	t.Parallel()
	var got []map[string]any
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != aggregatePath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		gotQuery = r.URL.RawQuery
		_ = json.NewDecoder(r.Body).Decode(&got)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{
			"name": "product",
			"buckets": []map[string]any{
				{"label": "epp", "count": 10},
				{"label": "idp", "count": 3},
			},
		}}})
	}))

	buckets, err := alerts.Aggregate(t.Context(), c, alerts.AggregateParams{Field: "product", Filter: "status:'new'", Size: 5})
	if err != nil {
		t.Fatalf("Aggregate() error = %v", err)
	}
	if fmt.Sprint(buckets) != "[{epp 10} {idp 3}]" {
		t.Errorf("Aggregate() = %v, want epp 10, idp 3", buckets)
	}
	if len(got) != 1 || got[0]["type"] != "terms" || got[0]["field"] != "product" ||
		got[0]["filter"] != "status:'new'+show_in_ui:true" || got[0]["size"] != float64(5) {
		t.Errorf("request body = %v", got)
	}
	if !strings.Contains(gotQuery, "include_hidden=true") {
		t.Errorf("query %q: want include_hidden=true so only the filter decides visibility", gotQuery)
	}
}

func TestAggregate_DateHistogram(t *testing.T) {
	t.Parallel()
	var got []map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{
			"buckets": []map[string]any{{"label": 1764633600000, "key_as_string": "2026-12-01", "count": 7}},
		}}})
	}))

	buckets, err := alerts.Aggregate(t.Context(), c, alerts.AggregateParams{Field: "created_timestamp", Interval: "day", IncludeHidden: true})
	if err != nil {
		t.Fatalf("Aggregate() error = %v", err)
	}
	if fmt.Sprint(buckets) != "[{2026-12-01 7}]" {
		t.Errorf("Aggregate() = %v, want one bucket for 2026-12-01", buckets)
	}
	if got[0]["type"] != "date_histogram" || got[0]["interval"] != "day" || got[0]["filter"] != nil && got[0]["filter"] != "" {
		t.Errorf("request body = %v", got)
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}))
	_, err := alerts.List(t.Context(), c, alerts.ListParams{}, nil)
	if err == nil || !strings.Contains(err.Error(), "Alerts: Read") {
		t.Fatalf("List() error = %v, want a message naming the Alerts: Read scope", err)
	}
}

func TestGet_UnknownIDsAreNotAnError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusBadRequest, map[string]any{
			"errors": []map[string]any{{"code": 400, "message": "at least one identifier should be present in the request"}},
		})
	}))
	got, err := alerts.Get(t.Context(), c, []string{"not-a-real-id"}, false)
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("Get(unknown) = %v, %v; want an empty result and no error", got, err)
	}
}

func TestGet_OtherBadRequestIsAnError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusBadRequest, map[string]any{
			"errors": []map[string]any{{"code": 400, "message": "something else"}},
		})
	}))
	if _, err := alerts.Get(t.Context(), c, []string{"x"}, false); err == nil {
		t.Error("Get() error = nil, want the 400 error")
	}
}

func TestUpdate_UnknownIDsChangeNothing(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusBadRequest, map[string]any{
			"errors": []map[string]any{{"code": 400, "message": "at least one identifier should be present in the request"}},
		})
	}))
	status := "closed"
	n, err := alerts.Update(t.Context(), c, []string{"not-a-real-id"}, alerts.UpdateParams{Status: &status})
	if err != nil || n != 0 {
		t.Errorf("Update(unknown) = %d, %v; want 0 and no error", n, err)
	}
}
