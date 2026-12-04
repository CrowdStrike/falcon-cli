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
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/compliance"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

const (
	frameworksQueryPath   = "/cloud-policies/queries/compliance/frameworks/v1"
	controlsQueryPath     = "/cloud-policies/queries/compliance/controls/v1"
	controlsEntitiesPath  = "/cloud-policies/entities/compliance/controls/v1"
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

func TestFrameworkPostures_DiscoversIDs(t *testing.T) {
	t.Parallel()
	var gotQuery, gotFilter, gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case frameworksQueryPath:
			gotQuery = r.URL.RawQuery
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"cis-aws", "nist"}})
		case frameworkPosturesPath:
			gotFilter, gotIDs = r.URL.Query().Get("filter"), r.URL.Query().Get("ids")
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"name": "CIS AWS"}, {"name": "NIST"}}})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := compliance.FrameworkPostures(t.Context(), c, compliance.FrameworkPosturesParams{Filter: "cloud_provider:'aws'"})
	if err != nil {
		t.Fatalf("FrameworkPostures() error = %v", err)
	}
	if len(got) != 2 || got[0].Name == nil || *got[0].Name != "CIS AWS" {
		t.Errorf("FrameworkPostures() = %v, want CIS AWS, NIST", got)
	}
	if !strings.Contains(gotQuery, "filter=cloud_provider") {
		t.Errorf("query %q missing filter", gotQuery)
	}
	// The posture summaries endpoint takes ids as one comma-separated value.
	if gotIDs != "cis-aws,nist" || gotFilter != "cloud_provider:'aws'" {
		t.Errorf("summaries ids, filter = %q, %q; want cis-aws,nist and the filter", gotIDs, gotFilter)
	}
}

func TestFrameworkPostures_IDsSkipDiscovery(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != frameworkPosturesPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		if got := r.URL.Query()["ids"]; len(got) != 1 || got[0] != "cis-aws" {
			t.Errorf("ids = %v, want [cis-aws]", got)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"name": "CIS AWS"}}})
	}))

	got, err := compliance.FrameworkPostures(t.Context(), c, compliance.FrameworkPosturesParams{IDs: []string{"cis-aws"}})
	if err != nil {
		t.Fatalf("FrameworkPostures() error = %v", err)
	}
	if len(got) != 1 {
		t.Errorf("FrameworkPostures() = %v, want one summary", got)
	}
}

func TestFrameworkPostures_NoIDsReturnsEmpty(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != frameworksQueryPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{}})
	}))

	got, err := compliance.FrameworkPostures(t.Context(), c, compliance.FrameworkPosturesParams{})
	if err != nil {
		t.Fatalf("FrameworkPostures() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("FrameworkPostures() = %#v, want empty non-nil slice", got)
	}
}

func TestFrameworkPostures_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, err := compliance.FrameworkPostures(t.Context(), c, compliance.FrameworkPosturesParams{})
	wantForbidden(t, err, "query compliance frameworks")

	_, err = compliance.FrameworkPostures(t.Context(), c, compliance.FrameworkPosturesParams{IDs: []string{"x"}})
	wantForbidden(t, err, "get compliance framework posture summaries")
}

func TestRulePostures_DiscoversIDs(t *testing.T) {
	t.Parallel()
	var gotQuery, gotFilter, gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case controlsQueryPath:
			gotQuery = r.URL.RawQuery
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"r1", "r2"}})
		case rulePosturesPath:
			gotFilter, gotIDs = r.URL.Query().Get("filter"), r.URL.Query().Get("ids")
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "r1"}, {"id": "r2"}}})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := compliance.RulePostures(t.Context(), c, compliance.RulePosturesParams{Filter: "cloud_provider:'azure'", Limit: 7})
	if err != nil {
		t.Fatalf("RulePostures() error = %v", err)
	}
	if len(got) != 2 || got[0].ID == nil || *got[0].ID != "r1" {
		t.Errorf("RulePostures() = %v, want r1, r2", got)
	}
	for _, want := range []string{"limit=7", "filter=cloud_provider"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if gotIDs != "r1,r2" || gotFilter != "cloud_provider:'azure'" {
		t.Errorf("summaries ids, filter = %q, %q; want r1,r2 and the filter", gotIDs, gotFilter)
	}
}

func TestRulePostures_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, err := compliance.RulePostures(t.Context(), c, compliance.RulePosturesParams{Limit: 10})
	wantForbidden(t, err, "query compliance controls")

	_, err = compliance.RulePostures(t.Context(), c, compliance.RulePosturesParams{IDs: []string{"x"}})
	wantForbidden(t, err, "get compliance rule posture summaries")
}

func TestListControls(t *testing.T) {
	t.Parallel()
	var gotQuery, gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == controlsQueryPath:
			gotQuery = r.URL.RawQuery
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a", "b"}})
		case r.URL.Path == controlsEntitiesPath && r.Method == http.MethodGet:
			gotIDs = strings.Join(r.URL.Query()["ids"], ",")
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"code": "a"}, {"code": "b"}}})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := compliance.ListControls(t.Context(), c, compliance.ListControlsParams{Filter: "compliance_control_authority:'CIS'", Sort: "name|asc", Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("ListControls() error = %v", err)
	}
	if len(got) != 2 || got[0].Code == nil || *got[0].Code != "a" {
		t.Errorf("ListControls() = %v, want controls a, b", got)
	}
	for _, want := range []string{"limit=2", "offset=4", "filter=compliance_control_authority", "sort=name"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if gotIDs != "a,b" {
		t.Errorf("entities ids = %q, want a,b", gotIDs)
	}
}

func TestListControls_EmptyReturnsNil(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != controlsQueryPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{}})
	}))

	got, err := compliance.ListControls(t.Context(), c, compliance.ListControlsParams{Limit: 10})
	if err != nil {
		t.Fatalf("ListControls() error = %v", err)
	}
	if got != nil {
		t.Errorf("ListControls() = %#v, want nil", got)
	}
}

func TestListControls_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, err := compliance.ListControls(t.Context(), c, compliance.ListControlsParams{Limit: 10})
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
