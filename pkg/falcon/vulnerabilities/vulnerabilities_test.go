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

package vulnerabilities_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/vulnerabilities"
)

const combinedPath = "/container-security/combined/vulnerabilities/v1"

func TestList(t *testing.T) {
	t.Parallel()
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != combinedPath {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"cve_id": "CVE-1"}, {"cve_id": "CVE-2"}}})
	}))

	got, err := vulnerabilities.List(t.Context(), c, vulnerabilities.ListParams{Filter: "severity:'CRITICAL'", Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 2 || got[0].CveID == nil || *got[0].CveID != "CVE-1" {
		t.Errorf("List() = %v, want CVE-1, CVE-2", got)
	}
	for _, want := range []string{"limit=2", "offset=4", "filter=severity"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
}

func TestList_ZeroOffsetNotSent(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("offset") {
			t.Errorf("query %q sends offset, want none", r.URL.RawQuery)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{}})
	}))

	got, err := vulnerabilities.List(t.Context(), c, vulnerabilities.ListParams{Limit: 25})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("List() = %#v, want empty non-nil slice", got)
	}
}

func TestList_MaxOffsetReturnsPartialResults(t *testing.T) {
	t.Parallel()
	var requests int
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if got := r.URL.Query().Get("offset"); got != "9900" {
			t.Errorf("offset = %q, want 9900", got)
		}
		page := make([]map[string]any, 100)
		for i := range page {
			page[i] = map[string]any{"cve_id": fmt.Sprintf("CVE-%d", i)}
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": page,
			"meta":      map[string]any{"pagination": map[string]any{"total": 50000}},
		})
	}))

	got, err := vulnerabilities.List(t.Context(), c, vulnerabilities.ListParams{Offset: 9900, All: true})
	if !errors.Is(err, falcon.ErrMaxOffset) {
		t.Fatalf("List() error = %v, want ErrMaxOffset", err)
	}
	if strings.Contains(err.Error(), "ReadCombinedVulnerabilities") {
		t.Errorf("List() error = %q, want it not wrapped by HandleAPIError", err)
	}
	if len(got) != 100 {
		t.Errorf("List() returned %d results, want the 100 fetched", len(got))
	}
	if requests != 1 {
		t.Errorf("requests = %d, want 1", requests)
	}
}

func TestList_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
	}))

	_, err := vulnerabilities.List(t.Context(), c, vulnerabilities.ListParams{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "ReadCombinedVulnerabilities: access denied (HTTP 403)") {
		t.Fatalf("List() error = %v, want a 403 access denied message", err)
	}
	if errors.Is(err, falcon.ErrMaxOffset) {
		t.Errorf("List() error = %v, want it not to be ErrMaxOffset", err)
	}
}
