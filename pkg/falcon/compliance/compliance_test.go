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
	"encoding/json"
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

const (
	frameworksQueryPath   = "/cloud-policies/queries/compliance/frameworks/v1"
	controlsEntitiesPath  = "/cloud-policies/entities/compliance/controls/v1"
	rulesQueryPath        = "/cloud-policies/queries/rules/v1"
	frameworkPosturesPath = "/cloud-security-compliance/entities/framework-posture-summaries/v1"
	rulePosturesPath      = "/cloud-security-compliance/entities/rule-posture-summaries/v1"
)

func forbidden(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}
}

func wantForbidden(t *testing.T, err error, op string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), op+": access denied (HTTP 403)") {
		t.Fatalf("error = %v, want %q access denied message", err, op)
	}
}

// postures fakes an ID query at queryPath, paged by offset and limit, and a
// posture summaries endpoint at posturesPath that takes at most maxIDs
// repeated ids= parameters. It records the requests.
type postures struct {
	queryPath, posturesPath string
	total, maxIDs           int

	mu        sync.Mutex
	limits    []string
	queries   []string
	batches   []int
	rawIDs    []string
	postFilts []string
}

func (p *postures) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p.mu.Lock()
		defer p.mu.Unlock()
		switch r.URL.Path {
		case p.queryPath:
			p.limits = append(p.limits, q.Get("limit"))
			p.queries = append(p.queries, r.URL.RawQuery)
			offset, _ := strconv.Atoi(q.Get("offset"))
			limit, _ := strconv.Atoi(q.Get("limit"))
			page := []string{}
			for i := offset; i < min(offset+limit, p.total); i++ {
				page = append(page, fmt.Sprintf("id%d", i))
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"resources": page,
				"meta":      map[string]any{"pagination": map[string]any{"total": p.total}},
			})
		case p.posturesPath:
			ids := q["ids"]
			p.batches = append(p.batches, len(ids))
			p.rawIDs = append(p.rawIDs, r.URL.RawQuery)
			p.postFilts = append(p.postFilts, q.Get("filter"))
			// Like the API: csv ids are not found, and too many is a 400.
			if len(ids) > p.maxIDs {
				falcontest.WriteJSON(t, w, http.StatusBadRequest, map[string]any{"errors": []map[string]any{{"code": 400, "message": "Too many IDs passed"}}})
				return
			}
			res := []map[string]any{}
			for _, id := range ids {
				if strings.Contains(id, ",") {
					falcontest.WriteJSON(t, w, http.StatusNotFound, map[string]any{"errors": []map[string]any{{"code": 404, "message": "not found"}}})
					return
				}
				res = append(res, map[string]any{"id": id, "name": id})
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": res})
		default:
			http.NotFound(w, r)
		}
	})
}

func frameworksAPI(total int) *postures {
	return &postures{queryPath: frameworksQueryPath, posturesPath: frameworkPosturesPath, total: total, maxIDs: compliance.MaxFrameworkIDs}
}

func rulesAPI(total int) *postures {
	return &postures{queryPath: rulesQueryPath, posturesPath: rulePosturesPath, total: total, maxIDs: compliance.MaxRuleIDs}
}

func TestFrameworkPostures_Walk(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		total       int
		params      compliance.PosturesParams
		wantN       int
		wantLimits  []string
		wantBatches []int
	}{
		{name: "limit under one page", total: 87, params: compliance.PosturesParams{Limit: 30}, wantN: 30, wantLimits: []string{"30"}, wantBatches: []int{20, 10}},
		{name: "no limit is one full page", total: 87, params: compliance.PosturesParams{}, wantN: 87, wantLimits: []string{"500"}, wantBatches: []int{20, 20, 20, 20, 7}},
		{name: "limit over one page asks only for the rest", total: 1200, params: compliance.PosturesParams{Limit: 520}, wantN: 520, wantLimits: []string{"500", "20"}},
		{name: "all", total: 1001, params: compliance.PosturesParams{All: true}, wantN: 1001, wantLimits: []string{"500", "500", "500"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := frameworksAPI(tt.total)
			c := falcontest.NewClient(t, api.handler(t))
			var pages int
			got, total, err := compliance.FrameworkPostures(t.Context(), c, tt.params, func(_, _ int64) error { pages++; return nil })
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if len(got) != tt.wantN || total != int64(tt.total) {
				t.Errorf("got %d summaries, total %d; want %d, %d", len(got), total, tt.wantN, tt.total)
			}
			if !slices.Equal(api.limits, tt.wantLimits) {
				t.Errorf("query limits %v, want %v", api.limits, tt.wantLimits)
			}
			if pages != len(tt.wantLimits) {
				t.Errorf("onPage called %d times, want once per page (%d)", pages, len(tt.wantLimits))
			}
			for _, n := range api.batches {
				if n > compliance.MaxFrameworkIDs {
					t.Errorf("a posture request has %d IDs, want at most %d", n, compliance.MaxFrameworkIDs)
				}
			}
			if tt.wantBatches != nil {
				gotBatches := slices.Clone(api.batches)
				slices.Sort(gotBatches)
				want := slices.Clone(tt.wantBatches)
				slices.Sort(want)
				if !slices.Equal(gotBatches, want) {
					t.Errorf("posture batches %v, want %v", api.batches, tt.wantBatches)
				}
			}
		})
	}
}

func TestRulePostures_Walk(t *testing.T) {
	t.Parallel()
	api := rulesAPI(1200)
	c := falcontest.NewClient(t, api.handler(t))
	got, total, err := compliance.RulePostures(t.Context(), c, compliance.PosturesParams{Limit: 800}, nil)
	if err != nil || len(got) != 800 || total != 1200 {
		t.Fatalf("got %d summaries, total %d, error %v; want 800, 1200, nil", len(got), total, err)
	}
	if !slices.Equal(api.limits, []string{"500", "300"}) {
		t.Errorf("query limits %v, want [500 300]", api.limits)
	}
	gotBatches := slices.Clone(api.batches)
	slices.Sort(gotBatches)
	if !slices.Equal(gotBatches, []int{100, 350, 350}) {
		t.Errorf("posture batches %v, want 350, 350 and 100", api.batches)
	}
	// The summaries keep the order of the IDs.
	if first, last := falcon.Deref(got[0].ID), falcon.Deref(got[len(got)-1].ID); first != "id0" || last != "id799" {
		t.Errorf("summaries run from %q to %q, want id0 to id799", first, last)
	}
}

// TestPostures_FilterIsForTheIDQuery checks that --filter goes to the ID
// query and not to the posture summaries, and that the summaries get one
// ids= for each ID.
func TestPostures_FilterIsForTheIDQuery(t *testing.T) {
	t.Parallel()
	api := rulesAPI(2)
	c := falcontest.NewClient(t, api.handler(t))
	got, _, err := compliance.RulePostures(t.Context(), c, compliance.PosturesParams{Filter: "rule_provider:'AWS'", Limit: 5}, nil)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %d summaries, error %v; want 2", len(got), err)
	}
	if !strings.Contains(api.queries[0], "filter=rule_provider") {
		t.Errorf("ID query %q has no filter", api.queries[0])
	}
	if api.postFilts[0] != "" {
		t.Errorf("posture filter = %q, want none", api.postFilts[0])
	}
	if api.rawIDs[0] != "ids=id0&ids=id1" {
		t.Errorf("posture query = %q, want ids=id0&ids=id1", api.rawIDs[0])
	}
}

func TestPostures_IDsSkipTheQuery(t *testing.T) {
	t.Parallel()
	ids := make([]string, 45)
	for i := range ids {
		ids[i] = fmt.Sprintf("f%d", i)
	}
	api := frameworksAPI(0)
	c := falcontest.NewClient(t, api.handler(t))
	got, total, err := compliance.FrameworkPostures(t.Context(), c, compliance.PosturesParams{IDs: ids, Limit: 5}, nil)
	if err != nil || len(got) != 45 || total != 0 {
		t.Fatalf("got %d summaries, total %d, error %v; want 45, 0, nil", len(got), total, err)
	}
	if len(api.limits) != 0 {
		t.Errorf("ID query called %d times, want none", len(api.limits))
	}
	if len(api.batches) != 3 {
		t.Errorf("posture requests = %v, want 3 batches for 45 IDs", api.batches)
	}
}

func TestPostures_NoMatchIsEmpty(t *testing.T) {
	t.Parallel()
	api := frameworksAPI(0)
	c := falcontest.NewClient(t, api.handler(t))
	got, _, err := compliance.FrameworkPostures(t.Context(), c, compliance.PosturesParams{}, nil)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("got %#v, %v; want an empty non-nil slice", got, err)
	}
	if len(api.batches) != 0 {
		t.Errorf("posture requests = %d, want none", len(api.batches))
	}
	rapi := rulesAPI(0)
	rc := falcontest.NewClient(t, rapi.handler(t))
	rules, _, err := compliance.RulePostures(t.Context(), rc, compliance.PosturesParams{}, nil)
	if err != nil || rules == nil || len(rules) != 0 {
		t.Fatalf("got %#v, %v; want an empty non-nil slice", rules, err)
	}
}

func TestFrameworkPostures_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, _, err := compliance.FrameworkPostures(t.Context(), c, compliance.PosturesParams{}, nil)
	wantForbidden(t, err, "query compliance frameworks")

	_, _, err = compliance.FrameworkPostures(t.Context(), c, compliance.PosturesParams{IDs: []string{"x"}}, nil)
	wantForbidden(t, err, "get compliance framework posture summaries")
}

func TestRulePostures_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, _, err := compliance.RulePostures(t.Context(), c, compliance.PosturesParams{Limit: 10}, nil)
	wantForbidden(t, err, "query policy rules")

	_, _, err = compliance.RulePostures(t.Context(), c, compliance.PosturesParams{IDs: []string{"x"}}, nil)
	wantForbidden(t, err, "get compliance rule posture summaries")
}

func TestListControls_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, _, err := compliance.ListControls(t.Context(), c, compliance.ListControlsParams{Limit: 10}, nil)
	wantForbidden(t, err, "query compliance controls")
}

func TestGetControls(t *testing.T) {
	t.Parallel()
	var gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != controlsEntitiesPath || r.Method != http.MethodGet {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		gotIDs = strings.Join(r.URL.Query()["ids"], ",")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"code": "a"}}})
	}))

	got, err := compliance.GetControls(t.Context(), c, []string{"a", "b"})
	if err != nil {
		t.Fatalf("GetControls() error = %v", err)
	}
	if len(got) != 1 || *got[0].Code != "a" {
		t.Errorf("GetControls() = %v, want control a", got)
	}
	if gotIDs != "a,b" {
		t.Errorf("ids = %q, want a,b", gotIDs)
	}
}

func TestGetControls_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, err := compliance.GetControls(t.Context(), c, []string{"a"})
	wantForbidden(t, err, "get compliance controls")
}

func TestCreateControl(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != controlsEntitiesPath || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"name": "Enc", "code": "C1"}}})
	}))

	got, err := compliance.CreateControl(t.Context(), c, compliance.CreateControlParams{Name: "Enc", FrameworkID: "fw", SectionName: "Data"})
	if err != nil {
		t.Fatalf("CreateControl() error = %v", err)
	}
	if got == nil || *got.Code != "C1" {
		t.Errorf("CreateControl() = %v, want control C1", got)
	}
	want := map[string]any{"name": "Enc", "description": "", "framework_id": "fw", "section_name": "Data"}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("body[%q] = %v, want %q", k, body[k], v)
		}
	}
}

func TestCreateControl_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, err := compliance.CreateControl(t.Context(), c, compliance.CreateControlParams{Name: "x"})
	wantForbidden(t, err, "create compliance control")
}

func TestDeleteControls(t *testing.T) {
	t.Parallel()
	var gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != controlsEntitiesPath || r.Method != http.MethodDelete {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		gotIDs = strings.Join(r.URL.Query()["ids"], ",")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a", "b"}})
	}))

	if err := compliance.DeleteControls(t.Context(), c, []string{"a", "b"}); err != nil {
		t.Fatalf("DeleteControls() error = %v", err)
	}
	if gotIDs != "a,b" {
		t.Errorf("ids = %q, want a,b", gotIDs)
	}
}

func TestDeleteControls_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	wantForbidden(t, compliance.DeleteControls(t.Context(), c, []string{"a"}), "delete compliance controls")
}
