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

package risks_test

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/risks"
)

const risksPath = "/cloud-security-risks/combined/cloud-risks/v1"

func TestList(t *testing.T) {
	t.Parallel()
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != risksPath {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		gotQuery = r.URL.RawQuery
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "r1", "severity": "High"}}})
	}))

	got, err := risks.List(t.Context(), c, risks.ListParams{Filter: "severity:'High'", Sort: "severity|desc", Limit: 5, Offset: 10})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 1 || got[0].ID == nil || *got[0].ID != "r1" || got[0].Severity == nil || *got[0].Severity != "High" {
		t.Errorf("List() = %v, want risk r1", got)
	}
	for _, want := range []string{"limit=5", "offset=10", "filter=severity", "sort=severity"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
}

// The API returns remediation_plan as an object. gofalcon before v0.26.0
// modeled it as a string, and every List call failed to decode.
func TestList_RemediationPlanObject(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{
			"id": "r1",
			"remediation_plan": map[string]any{
				"summary": "Restrict the bucket policy",
				"steps":   []map[string]any{{"title": "Remove public access", "severity": "High"}},
			},
		}}})
	}))

	got, err := risks.List(t.Context(), c, risks.ListParams{Limit: 1})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 1 || got[0].RemediationPlan == nil {
		t.Fatalf("List() = %v, want one risk with a remediation plan", got)
	}
	plan := got[0].RemediationPlan
	if plan.Summary != "Restrict the bucket policy" || len(plan.Steps) != 1 || plan.Steps[0].Title != "Remove public access" {
		t.Errorf("RemediationPlan = %+v, want the summary and one step", plan)
	}
}

func TestList_AllFollowsTotal(t *testing.T) {
	t.Parallel()
	var offsets, limits []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		offsets = append(offsets, q.Get("offset"))
		limits = append(limits, q.Get("limit"))
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": []map[string]any{{"id": "r" + q.Get("offset")}},
			"meta":      map[string]any{"pagination": map[string]any{"total": 2}},
		})
	}))

	got, err := risks.List(t.Context(), c, risks.ListParams{All: true})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("List() returned %d risks, want 2", len(got))
	}
	if !slices.Equal(offsets, []string{"0", "1"}) {
		t.Errorf("offsets = %q, want [0 1]", offsets)
	}
	if !slices.Equal(limits, []string{strconv.Itoa(1000), strconv.Itoa(1000)}) {
		t.Errorf("limits = %q, want the 1000 maximum", limits)
	}
}

func TestList_AllEmpty(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
	}))

	got, err := risks.List(t.Context(), c, risks.ListParams{All: true})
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

	_, err := risks.List(t.Context(), c, risks.ListParams{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "list cloud risks: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}
