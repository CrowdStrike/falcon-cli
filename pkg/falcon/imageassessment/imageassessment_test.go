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

package imageassessment_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/imageassessment"
)

const policiesPath = "/container-security/entities/image-assessment-policies/v1"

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

func assertForbidden(t *testing.T, err error, operation string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "access denied (HTTP 403)") {
		t.Fatalf("error = %v, want a 403 access denied message", err)
	}
	if !strings.HasPrefix(err.Error(), operation+":") {
		t.Errorf("error = %q, want operation %q", err, operation)
	}
}

func TestList(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != policiesPath {
			http.NotFound(w, r)
			return
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{
			{"policy_id": "p1", "name": "Prod", "is_enabled": true},
			{"policy_id": "p2", "name": "Dev"},
		}})
	}))

	got, err := imageassessment.List(t.Context(), c)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 || *got[0].PolicyID != "p1" || *got[1].Name != "Dev" || !*got[0].IsEnabled {
		t.Errorf("List() = %v, want policies p1, p2", got)
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	_, err := imageassessment.List(t.Context(), falcontest.NewClient(t, forbidden(t)))
	assertForbidden(t, err, "list image assessment policies")
}

func TestCreate(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != policiesPath {
			http.NotFound(w, r)
			return
		}
		body = decodeBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"policy_id": "p1", "name": "Prod"}}})
	}))

	got, err := imageassessment.Create(t.Context(), c, imageassessment.CreateParams{Name: "Prod", Description: "for prod"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if len(got) != 1 || *got[0].PolicyID != "p1" {
		t.Errorf("Create() = %v, want policy p1", got)
	}
	if body["name"] != "Prod" || body["description"] != "for prod" {
		t.Errorf("body = %v, want name Prod and description", body)
	}
}

func TestCreate_EmptyDescriptionOmitted(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = decodeBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
	}))

	if _, err := imageassessment.Create(t.Context(), c, imageassessment.CreateParams{Name: "Prod"}); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, ok := body["description"]; ok {
		t.Errorf("body = %v, want no description", body)
	}
}

func TestCreate_APIError(t *testing.T) {
	t.Parallel()
	_, err := imageassessment.Create(t.Context(), falcontest.NewClient(t, forbidden(t)), imageassessment.CreateParams{Name: "x"})
	assertForbidden(t, err, "create image assessment policy")
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	name, desc, enabled := "New", "", false
	var gotID string
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.URL.Path != policiesPath {
			http.NotFound(w, r)
			return
		}
		gotID = r.URL.Query().Get("id")
		body = decodeBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"policy_id": "p1", "name": name}}})
	}))

	got, err := imageassessment.Update(t.Context(), c, imageassessment.UpdateParams{ID: "p1", Name: &name, Description: &desc, Enabled: &enabled})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if len(got) != 1 || *got[0].Name != name {
		t.Errorf("Update() = %v, want %q", got, name)
	}
	if gotID != "p1" {
		t.Errorf("id = %q, want p1", gotID)
	}
	if body["name"] != name || body["description"] != "" || body["is_enabled"] != false {
		t.Errorf("body = %v, want name %q, empty description, is_enabled false", body, name)
	}
}

func TestUpdate_UnsetFieldsSentAsNull(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = decodeBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
	}))

	if _, err := imageassessment.Update(t.Context(), c, imageassessment.UpdateParams{ID: "p1"}); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	// The API model has no omitempty, so unset fields go out as null rather
	// than a zero value.
	for _, k := range []string{"name", "description", "is_enabled"} {
		if v, ok := body[k]; !ok || v != nil {
			t.Errorf("body[%q] = %v (present %t), want null", k, v, ok)
		}
	}
}

func TestUpdate_APIError(t *testing.T) {
	t.Parallel()
	_, err := imageassessment.Update(t.Context(), falcontest.NewClient(t, forbidden(t)), imageassessment.UpdateParams{ID: "p1"})
	assertForbidden(t, err, "update image assessment policy")
}

func TestDelete(t *testing.T) {
	t.Parallel()
	var gotID string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != policiesPath {
			http.NotFound(w, r)
			return
		}
		gotID = r.URL.Query().Get("id")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"p1"}})
	}))

	if err := imageassessment.Delete(t.Context(), c, "p1"); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if gotID != "p1" {
		t.Errorf("id = %q, want p1", gotID)
	}
}

func TestDelete_APIError(t *testing.T) {
	t.Parallel()
	err := imageassessment.Delete(t.Context(), falcontest.NewClient(t, forbidden(t)), "p1")
	assertForbidden(t, err, "delete image assessment policy")
}
