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

package policies_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
)

const (
	rulesQueryPath = "/cloud-policies/queries/rules/v1"
	rulesPath      = "/cloud-policies/entities/rules/v1"
	overridesPath  = "/cloud-policies/entities/rule-overrides/v1"
)

// forbidden answers every request with HTTP 403.
func forbidden(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}
}

// decodeBody decodes the JSON request body of r into a map.
func decodeBody(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Errorf("decode request body: %v", err)
	}
	return body
}

func assertForbidden(t *testing.T, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "access denied (HTTP 403)") {
		t.Fatalf("error = %v, want a 403 access denied message", err)
	}
}

func TestListRules(t *testing.T) {
	t.Parallel()
	var gotQuery, gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == rulesQueryPath:
			gotQuery = r.URL.RawQuery
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a", "b"}})
		case r.Method == http.MethodGet && r.URL.Path == rulesPath:
			gotIDs = strings.Join(r.URL.Query()["ids"], ",")
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"uuid": "a"}, {"uuid": "b"}}})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := policies.ListRules(t.Context(), c, policies.ListRulesParams{Filter: "rule_provider:'AWS'", Sort: "rule_name.asc", Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("ListRules() error = %v", err)
	}
	if len(got) != 2 || *got[0].UUID != "a" || *got[1].UUID != "b" {
		t.Errorf("ListRules() = %v, want rules a, b", got)
	}
	for _, want := range []string{"limit=2", "offset=4", "filter=rule_provider", "sort=rule_name.asc"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if gotIDs != "a,b" {
		t.Errorf("entities ids = %q, want a,b", gotIDs)
	}
}

func TestListRules_AllPagesAndClampsLimit(t *testing.T) {
	t.Parallel()
	var offsets, limits []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case rulesQueryPath:
			q := r.URL.Query()
			offsets = append(offsets, q.Get("offset"))
			limits = append(limits, q.Get("limit"))
			ids := []string{"a"}
			if q.Get("offset") == "1" {
				ids = []string{"b"}
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"resources": ids,
				"meta":      map[string]any{"pagination": map[string]any{"total": 2}},
			})
		case rulesPath:
			res := []map[string]any{}
			for _, id := range r.URL.Query()["ids"] {
				res = append(res, map[string]any{"uuid": id})
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": res})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := policies.ListRules(t.Context(), c, policies.ListRulesParams{All: true, Limit: 1000})
	if err != nil {
		t.Fatalf("ListRules() error = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ListRules() returned %d rules, want 2", len(got))
	}
	if strings.Join(offsets, ",") != "0,1" {
		t.Errorf("offsets = %v, want 0,1", offsets)
	}
	if limits[0] != "500" {
		t.Errorf("limit = %s, want clamped to 500", limits[0])
	}
}

func TestListRules_EmptyReturnsNil(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != rulesQueryPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{}})
	}))

	got, err := policies.ListRules(t.Context(), c, policies.ListRulesParams{Limit: 10})
	if err != nil {
		t.Fatalf("ListRules() error = %v", err)
	}
	if got != nil {
		t.Errorf("ListRules() = %#v, want nil", got)
	}
}

func TestListRules_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, err := policies.ListRules(t.Context(), c, policies.ListRulesParams{Limit: 10})
	assertForbidden(t, err)
	if !strings.HasPrefix(err.Error(), "query policy rules:") {
		t.Errorf("error = %q, want the query policy rules operation", err)
	}
}

func TestListRules_EntitiesError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == rulesQueryPath {
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a"}})
			return
		}
		forbidden(t)(w, r)
	}))
	_, err := policies.ListRules(t.Context(), c, policies.ListRulesParams{Limit: 10})
	assertForbidden(t, err)
	if !strings.HasPrefix(err.Error(), "get policy rules:") {
		t.Errorf("error = %q, want the get policy rules operation", err)
	}
}

func TestGetRules(t *testing.T) {
	t.Parallel()
	var gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != rulesPath {
			http.NotFound(w, r)
			return
		}
		gotIDs = strings.Join(r.URL.Query()["ids"], ",")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"uuid": "a", "name": "Rule A"}}})
	}))

	got, err := policies.GetRules(t.Context(), c, []string{"a", "b"})
	if err != nil {
		t.Fatalf("GetRules() error = %v", err)
	}
	if len(got) != 1 || *got[0].Name != "Rule A" {
		t.Errorf("GetRules() = %v, want Rule A", got)
	}
	if gotIDs != "a,b" {
		t.Errorf("ids = %q, want a,b", gotIDs)
	}
}

func TestGetRules_APIError(t *testing.T) {
	t.Parallel()
	_, err := policies.GetRules(t.Context(), falcontest.NewClient(t, forbidden(t)), []string{"a"})
	assertForbidden(t, err)
}

func TestCreateRule(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != rulesPath {
			http.NotFound(w, r)
			return
		}
		body = decodeBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"uuid": "new", "name": "My Rule"}}})
	}))

	got, err := policies.CreateRule(t.Context(), c, policies.CreateRuleParams{
		Name: "My Rule", Description: "desc", Provider: "AWS", Domain: "CSPM",
	})
	if err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}
	if len(got) != 1 || *got[0].UUID != "new" {
		t.Errorf("CreateRule() = %v, want rule new", got)
	}
	want := map[string]string{"name": "My Rule", "description": "desc", "provider": "AWS", "domain": "CSPM", "logic": "true"}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("body[%q] = %v, want %q", k, body[k], v)
		}
	}
}

func TestCreateRule_APIError(t *testing.T) {
	t.Parallel()
	_, err := policies.CreateRule(t.Context(), falcontest.NewClient(t, forbidden(t)), policies.CreateRuleParams{Name: "x"})
	assertForbidden(t, err)
}

func TestUpdateRule(t *testing.T) {
	t.Parallel()
	name, sev := "New Name", int64(4)
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.URL.Path != rulesPath {
			http.NotFound(w, r)
			return
		}
		body = decodeBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"uuid": "id1", "name": name}}})
	}))

	got, err := policies.UpdateRule(t.Context(), c, policies.UpdateRuleParams{ID: "id1", Name: &name, Severity: &sev})
	if err != nil {
		t.Fatalf("UpdateRule() error = %v", err)
	}
	if len(got) != 1 || *got[0].Name != name {
		t.Errorf("UpdateRule() = %v, want %q", got, name)
	}
	if body["uuid"] != "id1" || body["name"] != name || body["severity"] != float64(4) {
		t.Errorf("body = %v, want uuid id1, name %q, severity 4", body, name)
	}
	if _, ok := body["description"]; ok {
		t.Errorf("body = %v, want no description", body)
	}
}

func TestUpdateRule_UnsetFieldsOmitted(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = decodeBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
	}))

	if _, err := policies.UpdateRule(t.Context(), c, policies.UpdateRuleParams{ID: "id1"}); err != nil {
		t.Fatalf("UpdateRule() error = %v", err)
	}
	for _, k := range []string{"name", "description"} {
		if _, ok := body[k]; ok {
			t.Errorf("body = %v, want no %s", body, k)
		}
	}
	// The API model has no omitempty on severity, so it is always sent.
	if body["severity"] != float64(0) {
		t.Errorf("body[severity] = %v, want 0", body["severity"])
	}
}

func TestUpdateRule_APIError(t *testing.T) {
	t.Parallel()
	_, err := policies.UpdateRule(t.Context(), falcontest.NewClient(t, forbidden(t)), policies.UpdateRuleParams{ID: "id1"})
	assertForbidden(t, err)
}

func TestDeleteRules(t *testing.T) {
	t.Parallel()
	var gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != rulesPath {
			http.NotFound(w, r)
			return
		}
		gotIDs = strings.Join(r.URL.Query()["ids"], ",")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a", "b"}})
	}))

	if err := policies.DeleteRules(t.Context(), c, []string{"a", "b"}); err != nil {
		t.Fatalf("DeleteRules() error = %v", err)
	}
	if gotIDs != "a,b" {
		t.Errorf("ids = %q, want a,b", gotIDs)
	}
}

func TestDeleteRules_APIError(t *testing.T) {
	t.Parallel()
	assertForbidden(t, policies.DeleteRules(t.Context(), falcontest.NewClient(t, forbidden(t)), []string{"a"}))
}

func TestGetOverrides(t *testing.T) {
	t.Parallel()
	var gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != overridesPath {
			http.NotFound(w, r)
			return
		}
		gotIDs = strings.Join(r.URL.Query()["ids"], ",")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"uuid": "o1", "rule_id": "r1"}}})
	}))

	got, err := policies.GetOverrides(t.Context(), c, []string{"o1"})
	if err != nil {
		t.Fatalf("GetOverrides() error = %v", err)
	}
	if len(got) != 1 || *got[0].UUID != "o1" || got[0].RuleID != "r1" {
		t.Errorf("GetOverrides() = %v, want override o1", got)
	}
	if gotIDs != "o1" {
		t.Errorf("ids = %q, want o1", gotIDs)
	}
}

func TestGetOverrides_APIError(t *testing.T) {
	t.Parallel()
	_, err := policies.GetOverrides(t.Context(), falcontest.NewClient(t, forbidden(t)), []string{"o1"})
	assertForbidden(t, err)
}

func TestCreateOverride(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != overridesPath {
			http.NotFound(w, r)
			return
		}
		body = decodeBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"o1"}})
	}))

	got, err := policies.CreateOverride(t.Context(), c, policies.CreateOverrideParams{
		RuleID: "r1", OverrideType: "disable", Crn: "crn:1", TargetRegion: "*",
		Reason: "why", Comment: "note", Details: "{}",
	})
	if err != nil {
		t.Fatalf("CreateOverride() error = %v", err)
	}
	if len(got) != 1 || got[0] != "o1" {
		t.Errorf("CreateOverride() = %v, want [o1]", got)
	}
	overrides, _ := body["overrides"].([]any)
	if len(overrides) != 1 {
		t.Fatalf("body = %v, want one override", body)
	}
	o, _ := overrides[0].(map[string]any)
	want := map[string]string{
		"rule_id": "r1", "override_type": "disable", "crn": "crn:1", "target_region": "*",
		"reason": "why", "comment": "note", "overrides_details": "{}",
	}
	for k, v := range want {
		if o[k] != v {
			t.Errorf("override[%q] = %v, want %q", k, o[k], v)
		}
	}
}

func TestCreateOverride_APIError(t *testing.T) {
	t.Parallel()
	_, err := policies.CreateOverride(t.Context(), falcontest.NewClient(t, forbidden(t)), policies.CreateOverrideParams{RuleID: "r1"})
	assertForbidden(t, err)
}

func TestDeleteOverrides(t *testing.T) {
	t.Parallel()
	var gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != overridesPath {
			http.NotFound(w, r)
			return
		}
		gotIDs = strings.Join(r.URL.Query()["ids"], ",")
		w.WriteHeader(http.StatusNoContent)
	}))

	if err := policies.DeleteOverrides(t.Context(), c, []string{"o1", "o2"}); err != nil {
		t.Fatalf("DeleteOverrides() error = %v", err)
	}
	if gotIDs != "o1,o2" {
		t.Errorf("ids = %q, want o1,o2", gotIDs)
	}
}

func TestDeleteOverrides_APIError(t *testing.T) {
	t.Parallel()
	assertForbidden(t, policies.DeleteOverrides(t.Context(), falcontest.NewClient(t, forbidden(t)), []string{"o1"}))
}
