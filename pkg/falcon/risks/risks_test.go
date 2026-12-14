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
	"encoding/json"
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

// The API returns remediation_plan and risk_summary as objects although the
// spec, and so the gofalcon model, declares strings.
func TestList_ObjectFieldsDeclaredAsStrings(t *testing.T) {
	t.Parallel()
	plan := map[string]any{
		"summary": "Restrict public access",
		"steps":   []map[string]any{{"title": "Block public access", "links": []map[string]any{{"url": "https://example.com"}}}},
	}
	summary := map[string]any{"narrative": "Public bucket", "severity_tone": "high", "risk_factors": []string{"public"}, "adversaries": []string{}}
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": []map[string]any{
				{"id": "r1", "severity": "High", "remediation_plan": plan, "risk_summary": summary},
				{"id": "r2", "remediation_plan": nil},
				{"id": "r3", "remediation_plan": "Rotate the key"},
			},
			"meta": map[string]any{"pagination": map[string]any{"total": 3}},
		})
	}))

	got, err := risks.List(t.Context(), c, risks.ListParams{Limit: 10})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 3 || got[0].ID == nil || *got[0].ID != "r1" || got[0].Severity == nil || *got[0].Severity != "High" {
		t.Fatalf("List() = %v, want risks r1, r2, r3", got)
	}

	out, err := json.Marshal(got[0])
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("Unmarshal(%s) error = %v", out, err)
	}
	for key, want := range map[string]any{"remediation_plan": plan, "risk_summary": summary} {
		wantJSON, _ := json.Marshal(want)
		gotJSON, _ := json.Marshal(decoded[key])
		if string(gotJSON) != string(wantJSON) {
			t.Errorf("%s = %s, want %s", key, gotJSON, wantJSON)
		}
		if n := strings.Count(string(out), `"`+key+`"`); n != 1 {
			t.Errorf("marshaled risk has %d %s keys, want 1", n, key)
		}
	}
	if decoded["id"] != "r1" || decoded["severity"] != "High" {
		t.Errorf("marshaled risk %s lost the embedded model fields", out)
	}
	if s := string(got[2].RemediationPlan); s != `"Rotate the key"` {
		t.Errorf("string remediation_plan = %s, want it kept", s)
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
