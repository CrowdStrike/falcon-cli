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

package suppression_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
)

const (
	queryPath    = "/cloud-policies/queries/suppression-rules/v1"
	entitiesPath = "/cloud-policies/entities/suppression-rules/v1"
)

var forbidden = map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}}

func readBody(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode body %q: %v", raw, err)
	}
	return body
}

func forbiddenClient(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, forbidden)
	}
}

func TestList(t *testing.T) {
	t.Parallel()
	var gotQuery, gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == queryPath:
			gotQuery = r.URL.RawQuery
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"a", "b"}})
		case r.Method == http.MethodGet && r.URL.Path == entitiesPath:
			gotIDs = strings.Join(r.URL.Query()["ids"], ",")
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "a"}, {"id": "b"}}})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := suppression.List(t.Context(), c, suppression.ListParams{Filter: "name:'x'", Sort: "created_at.desc", Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 || *got[0].ID != "a" || *got[1].ID != "b" {
		t.Errorf("List() = %v, want rules a, b", got)
	}
	for _, want := range []string{"limit=2", "offset=4", "filter=name", "sort=created_at.desc"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if gotIDs != "a,b" {
		t.Errorf("entities ids = %q, want a,b", gotIDs)
	}
}

func TestList_AllClampsLimit(t *testing.T) {
	t.Parallel()
	var gotLimit string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != queryPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		gotLimit = r.URL.Query().Get("limit")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{}})
	}))

	got, err := suppression.List(t.Context(), c, suppression.ListParams{All: true})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("List() = %#v, want empty non-nil slice", got)
	}
	if gotLimit != "50" {
		t.Errorf("limit = %q, want the API maximum 50", gotLimit)
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbiddenClient(t))

	_, err := suppression.List(t.Context(), c, suppression.ListParams{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "query suppression rules: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}

func TestGet(t *testing.T) {
	t.Parallel()
	var gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != entitiesPath {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		gotIDs = strings.Join(r.URL.Query()["ids"], ",")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "a", "name": "rule a"}}})
	}))

	got, err := suppression.Get(t.Context(), c, []string{"a", "b"})
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if len(got) != 1 || *got[0].ID != "a" || *got[0].Name != "rule a" {
		t.Errorf("Get() = %v, want rule a", got)
	}
	if gotIDs != "a,b" {
		t.Errorf("ids = %q, want a,b", gotIDs)
	}
}

func TestGet_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbiddenClient(t))

	_, err := suppression.Get(t.Context(), c, []string{"a"})
	if err == nil || !strings.Contains(err.Error(), "get suppression rules: access denied (HTTP 403)") {
		t.Fatalf("Get() error = %v, want a 403 access denied message", err)
	}
}

func TestCreate(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != entitiesPath {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		body = readBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"new-id"}})
	}))

	got, err := suppression.Create(t.Context(), c, suppression.CreateParams{
		Name:              "My Rule",
		Domain:            "cspm",
		Subdomain:         "IOM",
		ScopeType:         "all_assets",
		SuppressionReason: "false_positive",
		RuleSelectionType: "rule_selection_filter",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if len(got) != 1 || got[0] != "new-id" {
		t.Errorf("Create() = %v, want [new-id]", got)
	}
	want := map[string]string{
		"name":                "My Rule",
		"domain":              "cspm",
		"subdomain":           "IOM",
		"scope_type":          "all_assets",
		"suppression_reason":  "false_positive",
		"rule_selection_type": "rule_selection_filter",
	}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("body[%q] = %v, want %q", k, body[k], v)
		}
	}
	if _, ok := body["description"]; ok {
		t.Errorf("body has description %v, want it omitted when empty", body["description"])
	}
}

func TestCreate_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbiddenClient(t))

	_, err := suppression.Create(t.Context(), c, suppression.CreateParams{Name: "x"})
	if err == nil || !strings.Contains(err.Error(), "CreateSuppressionRule: access denied (HTTP 403)") ||
		!strings.Contains(err.Error(), string(falcon.ScopeCloudPoliciesWrite)) {
		t.Fatalf("Create() error = %v, want a 403 message naming the write scope", err)
	}
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.URL.Path != entitiesPath {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		body = readBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "r1", "name": "renamed"}}})
	}))

	name, desc, reason, expires := "renamed", "why", "accepted_risk", "2025-12-31"
	got, err := suppression.Update(t.Context(), c, suppression.UpdateParams{
		ID:                        "r1",
		Name:                      &name,
		Description:               &desc,
		SuppressionReason:         &reason,
		SuppressionExpirationDate: &expires,
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if got == nil || *got.ID != "r1" || *got.Name != "renamed" {
		t.Errorf("Update() = %v, want rule r1 named renamed", got)
	}
	want := map[string]string{
		"id":                          "r1",
		"name":                        "renamed",
		"description":                 "why",
		"suppression_reason":          "accepted_risk",
		"suppression_expiration_date": "2025-12-31",
	}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("body[%q] = %v, want %q", k, body[k], v)
		}
	}
}

func TestUpdate_UnsetFieldsOmitted(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = readBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
	}))

	got, err := suppression.Update(t.Context(), c, suppression.UpdateParams{ID: "r1"})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if got != nil {
		t.Errorf("Update() = %v, want nil when the API returns no rule", got)
	}
	if body["id"] != "r1" {
		t.Errorf("body[id] = %v, want r1", body["id"])
	}
	for _, k := range []string{"name", "suppression_reason", "suppression_expiration_date"} {
		if v, ok := body[k]; ok {
			t.Errorf("body has %s = %v, want it omitted", k, v)
		}
	}
	// The API model has no omitempty on description, so an unset
	// description is sent as null rather than as a value.
	if v, ok := body["description"]; !ok || v != nil {
		t.Errorf("body[description] = %v (present %t), want null", v, ok)
	}
}

func TestUpdate_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbiddenClient(t))

	_, err := suppression.Update(t.Context(), c, suppression.UpdateParams{ID: "r1"})
	if err == nil || !strings.Contains(err.Error(), "update suppression rule: access denied (HTTP 403)") {
		t.Fatalf("Update() error = %v, want a 403 access denied message", err)
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	var gotIDs string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != entitiesPath {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		gotIDs = strings.Join(r.URL.Query()["ids"], ",")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "a"}, {"id": "b"}}})
	}))

	if err := suppression.Delete(t.Context(), c, []string{"a", "b"}); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if gotIDs != "a,b" {
		t.Errorf("ids = %q, want a,b", gotIDs)
	}
}

func TestDelete_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbiddenClient(t))

	err := suppression.Delete(t.Context(), c, []string{"a"})
	if err == nil || !strings.Contains(err.Error(), "DeleteSuppressionRules: access denied (HTTP 403)") {
		t.Fatalf("Delete() error = %v, want a 403 access denied message", err)
	}
}
