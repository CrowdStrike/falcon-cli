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

package iac_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/iac"
)

const combinedPath = "/iac/combined/detections/v1"

func TestList(t *testing.T) {
	t.Parallel()
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != combinedPath {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"detection_uuid": "d1"}, {"detection_uuid": "d2"}}})
	}))

	got, err := iac.List(t.Context(), c, iac.ListParams{Filter: "severity:'high'", Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 || got[0].DetectionUUID == nil || *got[0].DetectionUUID != "d1" {
		t.Errorf("List() = %v, want detections d1, d2", got)
	}
	for _, want := range []string{"limit=2", "offset=4", "filter=severity"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
}

func TestList_AllPagesByTotal(t *testing.T) {
	t.Parallel()
	var offsets []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		offsets = append(offsets, q.Get("offset"))
		if got := q.Get("limit"); got != "100" {
			t.Errorf("limit = %q, want the default maximum 100", got)
		}
		id := "first"
		if q.Has("offset") {
			id = "second"
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": []map[string]any{{"detection_uuid": id}},
			"meta":      map[string]any{"pagination": map[string]any{"total": 2}},
		})
	}))

	got, err := iac.List(t.Context(), c, iac.ListParams{All: true})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 || *got[0].DetectionUUID != "first" || *got[1].DetectionUUID != "second" {
		t.Errorf("List() = %v, want first, second", got)
	}
	if strings.Join(offsets, ",") != ",1" {
		t.Errorf("offsets = %q, want no offset then 1", offsets)
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}))

	_, err := iac.List(t.Context(), c, iac.ListParams{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "CombinedDetections: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
}
