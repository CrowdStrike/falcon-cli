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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/crowdstrike/gofalcon/falcon/client"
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

func TestListRules_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))
	_, _, err := policies.ListRules(t.Context(), c, policies.ListRulesParams{Limit: 10}, nil)
	assertForbidden(t, err)
	if !strings.HasPrefix(err.Error(), "QueryRule:") {
		t.Errorf("error = %q, want the QueryRule operation", err)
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
	_, _, err := policies.ListRules(t.Context(), c, policies.ListRulesParams{Limit: 10}, nil)
	assertForbidden(t, err)
	if !strings.HasPrefix(err.Error(), "GetRule:") {
		t.Errorf("error = %q, want the GetRule operation", err)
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

	name := "n"
	if _, err := policies.UpdateRule(t.Context(), c, policies.UpdateRuleParams{ID: "id1", Name: &name}); err != nil {
		t.Fatalf("UpdateRule() error = %v", err)
	}
	// The gofalcon model always sends severity 0 (critical) and null lists.
	// An update of the name alone must not change them.
	want := map[string]any{"uuid": "id1", "name": "n"}
	if len(body) != len(want) || body["uuid"] != "id1" || body["name"] != "n" {
		t.Errorf("body = %v, want %v", body, want)
	}
}

func TestUpdateRule_SeverityCritical(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = decodeBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
	}))

	critical := int64(0)
	if _, err := policies.UpdateRule(t.Context(), c, policies.UpdateRuleParams{ID: "id1", Severity: &critical}); err != nil {
		t.Fatalf("UpdateRule() error = %v", err)
	}
	if v, ok := body["severity"]; !ok || v != float64(0) {
		t.Errorf("body = %v, want severity 0", body)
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

// TestGet_Batches checks that GetRules and GetOverrides send 250 IDs in
// requests of at most falcon.MaxIDsPerRequest.
func TestGet_Batches(t *testing.T) {
	t.Parallel()
	gets := map[string]func(context.Context, *client.CrowdStrikeAPISpecification, []string) (int, error){
		"GetRules": func(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) (int, error) {
			got, err := policies.GetRules(ctx, c, ids)
			return len(got), err
		},
		"GetOverrides": func(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) (int, error) {
			got, err := policies.GetOverrides(ctx, c, ids)
			return len(got), err
		},
	}
	for name, get := range gets {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var sizes []int
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ids := r.URL.Query()["ids"]
				mu.Lock()
				sizes = append(sizes, len(ids))
				mu.Unlock()
				res := []map[string]any{}
				for _, id := range ids {
					res = append(res, map[string]any{"uuid": id})
				}
				falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": res})
			}))
			ids := make([]string, 250)
			for i := range ids {
				ids[i] = fmt.Sprintf("id%d", i)
			}

			n, err := get(t.Context(), c, ids)
			if err != nil {
				t.Fatalf("%s() error = %v", name, err)
			}
			if n != len(ids) {
				t.Errorf("%s() returned %d items, want %d", name, n, len(ids))
			}
			slices.Sort(sizes)
			if !slices.Equal(sizes, []int{50, 100, 100}) {
				t.Errorf("request sizes = %v, want 50, 100, 100", sizes)
			}
		})
	}
}

func TestSeverities(t *testing.T) {
	t.Parallel()
	for n, want := range map[int64]string{0: "Critical", 1: "High", 2: "Medium", 3: "Informational", 7: "7"} {
		if got := policies.SeverityName(n); got != want {
			t.Errorf("SeverityName(%d) = %q, want %q", n, got, want)
		}
		if n > 3 {
			continue
		}
		if got, ok := policies.SeverityLevel(strings.ToLower(want)); !ok || got != n {
			t.Errorf("SeverityLevel(%q) = %d, %v; want %d", want, got, ok, n)
		}
	}
	if _, ok := policies.SeverityLevel("low"); ok {
		t.Error("SeverityLevel(low) is ok, want false")
	}
}
