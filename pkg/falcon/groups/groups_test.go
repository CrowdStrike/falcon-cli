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

package groups_test

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/groups"
)

const (
	combinedPath = "/cloud-security/combined/cloud-groups/v1"
	entitiesPath = "/cloud-security/entities/cloud-groups/v1"
)

func forbidden(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}
}

// undecodable returns a 403 whose body the assetgroupmanager error model
// cannot decode, as the API does when the endpoints feature flag is off.
func undecodable(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": "PermissionDenied"})
	}
}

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

func TestList(t *testing.T) {
	t.Parallel()
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != combinedPath {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		gotQuery = r.URL.RawQuery
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "g1", "name": "prod"}}})
	}))

	got, err := groups.List(t.Context(), c, groups.ListParams{Filter: "environment:'prod'", Limit: 5, Offset: 10})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 1 || got[0].ID != "g1" || got[0].Name != "prod" {
		t.Errorf("List() = %v, want group g1", got)
	}
	for _, want := range []string{"limit=5", "offset=10", "filter=environment"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
}

func TestList_ZeroOffsetOmitted(t *testing.T) {
	t.Parallel()
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": nil})
	}))

	got, err := groups.List(t.Context(), c, groups.ListParams{Limit: 25})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("List() = %#v, want empty non-nil slice", got)
	}
	if strings.Contains(gotQuery, "offset") || strings.Contains(gotQuery, "filter") {
		t.Errorf("query %q should not send offset or filter", gotQuery)
	}
}

func TestList_AllFollowsTotal(t *testing.T) {
	t.Parallel()
	var offsets []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offsets = append(offsets, r.URL.Query().Get("offset"))
		off, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": []map[string]any{{"id": "g" + strconv.Itoa(off)}},
			"meta":      map[string]any{"pagination": map[string]any{"total": 2}},
		})
	}))

	got, err := groups.List(t.Context(), c, groups.ListParams{Limit: 1, All: true})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 || got[0].ID != "g0" || got[1].ID != "g1" {
		t.Errorf("List() = %v, want g0, g1", got)
	}
	if !slices.Equal(offsets, []string{"", "1"}) {
		t.Errorf("offsets = %q, want [\"\" \"1\"]", offsets)
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))

	_, err := groups.List(t.Context(), c, groups.ListParams{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "ListCloudGroupsExternal: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}

func TestList_UndecodableError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, undecodable(t))

	_, err := groups.List(t.Context(), c, groups.ListParams{Limit: 10})
	if err == nil || !strings.HasPrefix(err.Error(), "ListCloudGroupsExternal: request rejected by the API") {
		t.Fatalf("List() error = %v, want the feature flag hint", err)
	}
}

func TestGet(t *testing.T) {
	t.Parallel()
	var gotIDs []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != entitiesPath {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		gotIDs = r.URL.Query()["ids"]
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "a"}, {"id": "b"}}})
	}))

	got, err := groups.Get(t.Context(), c, []string{"a", "b"})
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "b" {
		t.Errorf("Get() = %v, want groups a, b", got)
	}
	if !slices.Equal(gotIDs, []string{"a", "b"}) {
		t.Errorf("ids = %q, want [a b]", gotIDs)
	}
}

func TestGet_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))

	_, err := groups.Get(t.Context(), c, []string{"a"})
	if err == nil || !strings.Contains(err.Error(), "ListCloudGroupsByIDExternal: access denied (HTTP 403)") {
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

	got, err := groups.Create(t.Context(), c, groups.CreateParams{Name: "prod", Environment: "production"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if !slices.Equal(got, []string{"new-id"}) {
		t.Errorf("Create() = %q, want [new-id]", got)
	}
	if body["name"] != "prod" || body["environment"] != "production" {
		t.Errorf("body = %v, want name and environment set", body)
	}
	// Description is always sent; an empty business unit is not.
	if v, ok := body["description"]; !ok || v != "" {
		t.Errorf("body description = %v (present %t), want empty string", v, ok)
	}
	if _, ok := body["business_unit"]; ok {
		t.Errorf("body = %v, want no business_unit", body)
	}
}

func TestCreate_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))

	_, err := groups.Create(t.Context(), c, groups.CreateParams{Name: "prod"})
	if err == nil || !strings.Contains(err.Error(), "CreateCloudGroupExternal: access denied (HTTP 403)") {
		t.Fatalf("Create() error = %v, want a 403 access denied message", err)
	}
}

func TestCreate_UndecodableError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, undecodable(t))

	_, err := groups.Create(t.Context(), c, groups.CreateParams{Name: "prod"})
	if err == nil || !strings.HasPrefix(err.Error(), "CreateCloudGroupExternal: request rejected by the API") {
		t.Fatalf("Create() error = %v, want the feature flag hint", err)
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
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"g1"}})
	}))

	desc := ""
	got, err := groups.Update(t.Context(), c, groups.UpdateParams{ID: "g1", Name: "renamed", Description: &desc})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if !slices.Equal(got, []string{"g1"}) {
		t.Errorf("Update() = %q, want [g1]", got)
	}
	if body["id"] != "g1" || body["name"] != "renamed" {
		t.Errorf("body = %v, want id and name set", body)
	}
	if v, ok := body["description"]; !ok || v != "" {
		t.Errorf("body description = %v (present %t), want empty string", v, ok)
	}
}

func TestUpdate_UnsetFieldsOmitted(t *testing.T) {
	t.Parallel()
	var body map[string]any
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = readBody(t, r)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"g1"}})
	}))

	if _, err := groups.Update(t.Context(), c, groups.UpdateParams{ID: "g1"}); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	for _, key := range []string{"name", "description", "environment", "business_unit"} {
		if _, ok := body[key]; ok {
			t.Errorf("body = %v, want no %s", body, key)
		}
	}
}

func TestUpdate_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))

	_, err := groups.Update(t.Context(), c, groups.UpdateParams{ID: "g1"})
	if err == nil || !strings.Contains(err.Error(), "UpdateCloudGroupExternal: access denied (HTTP 403)") {
		t.Fatalf("Update() error = %v, want a 403 access denied message", err)
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	var gotIDs []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != entitiesPath {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		gotIDs = r.URL.Query()["ids"]
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{})
	}))

	if err := groups.Delete(t.Context(), c, []string{"a", "b"}); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if !slices.Equal(gotIDs, []string{"a", "b"}) {
		t.Errorf("ids = %q, want [a b]", gotIDs)
	}
}

func TestDelete_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))

	err := groups.Delete(t.Context(), c, []string{"a"})
	if err == nil || !strings.Contains(err.Error(), "DeleteCloudGroupsExternal: access denied (HTTP 403)") {
		t.Fatalf("Delete() error = %v, want a 403 access denied message", err)
	}
}

func TestDistinctValues(t *testing.T) {
	t.Parallel()
	var queries []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != combinedPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		queries = append(queries, r.URL.RawQuery)
		var resources []map[string]any
		if r.URL.Query().Get("offset") == "" {
			// A full first page forces a second request.
			for i := range 200 {
				env := "prod"
				if i%2 == 1 {
					env = ""
				}
				resources = append(resources, map[string]any{"id": strconv.Itoa(i), "environment": env, "owners": []string{"o" + strconv.Itoa(i%3)}})
			}
		} else {
			resources = []map[string]any{{"id": "last", "environment": "dev"}}
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": resources})
	}))

	got, err := groups.DistinctValues(t.Context(), c, "environment")
	if err != nil {
		t.Fatalf("DistinctValues() error = %v", err)
	}
	if !slices.Equal(got, []string{"dev", "prod"}) {
		t.Errorf("DistinctValues() = %q, want [dev prod]", got)
	}
	if len(queries) != 2 || queries[0] != "limit=200" || !strings.Contains(queries[1], "offset=200") {
		t.Errorf("queries = %q, want limit=200 then offset=200", queries)
	}
}

func TestDistinctValues_Owner(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{
			{"id": "1", "owners": []string{"bob", "alice"}},
			{"id": "2", "owners": []string{}},
		}})
	}))

	got, err := groups.DistinctValues(t.Context(), c, "owner")
	if err != nil {
		t.Fatalf("DistinctValues() error = %v", err)
	}
	if !slices.Equal(got, []string{"bob"}) {
		t.Errorf("DistinctValues() = %q, want [bob]", got)
	}
}

func TestDistinctValues_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, forbidden(t))

	_, err := groups.DistinctValues(t.Context(), c, "environment")
	if err == nil || !strings.Contains(err.Error(), "ListCloudGroupsExternal: access denied (HTTP 403)") {
		t.Fatalf("DistinctValues() error = %v, want a 403 access denied message", err)
	}
}
