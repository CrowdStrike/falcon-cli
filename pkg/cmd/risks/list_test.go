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

package risks

import (
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

const risksPath = "/cloud-security-risks/combined/cloud-risks/v1"

// TestList_AllSortsAcrossPages checks that --grep and --sort-by apply to the
// combined result of every page, not to each page on its own. The fake API
// returns pages of two, as if it lowered the limit, so --all takes two
// requests.
func TestList_AllSortsAcrossPages(t *testing.T) {
	t.Parallel()
	pages := map[string]any{
		"0": map[string]any{
			"resources": []any{
				map[string]any{"id": "r1", "severity": "High", "rule_name": "Public bucket", "provider": "aws", "status": "open", "first_seen": "2025-06-01T12:00:00Z"},
				map[string]any{"id": "r2", "severity": "Low", "rule_name": "Unused key", "provider": "azure", "status": "open"},
			},
			"meta": map[string]any{"pagination": map[string]any{"total": 3}},
		},
		"2": map[string]any{
			"resources": []any{map[string]any{"id": "r3", "severity": "Low", "rule_name": "Open port", "provider": "gcp", "status": "open"}},
			"meta":      map[string]any{"pagination": map[string]any{"total": 3}},
		},
	}
	rec := cmdtest.NewRecorder(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := pages[r.URL.Query().Get("offset")]
		if r.URL.Path != risksPath || !ok {
			http.NotFound(w, r)
			return
		}
		falcontest.WriteJSON(t, w, http.StatusOK, body)
	}))
	env := cmdtest.NewEnv(t, rec)

	out, _, err := env.Run(NewRisksCmd(env.Factory), "list", "--all",
		"--grep", "low", "--sort-by", "-provider", "--output", "csv", "--columns", "id,provider,created")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	if want := "ID,PROVIDER,CREATED\nr3,gcp,\nr2,azure,\n"; out != want {
		t.Errorf("stdout =\n%s\nwant\n%s", out, want)
	}
	if n := len(rec.Requests(risksPath)); n != 2 {
		t.Errorf("requests = %d, want 2 pages", n)
	}

	out, _, err = env.Run(NewRisksCmd(env.Factory), "list", "--limit", "2", "--output", "csv", "--columns", "id,created")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	if !strings.HasPrefix(out, "ID,CREATED\nr1,2025-06-01\n") || strings.Contains(out, "r3") {
		t.Errorf("single page stdout =\n%s", out)
	}
}
