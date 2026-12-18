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

package alerts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

func TestFilterFlagsBuild(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ff   filterFlags
		want string
	}{
		{"empty", filterFlags{}, ""},
		{"filter only", filterFlags{Filter: "tactic:'Execution'"}, "tactic:'Execution'"},
		{"one product", filterFlags{Products: []string{"epp"}}, "product:'epp'"},
		{"many products", filterFlags{Products: []string{"epp", "idp"}}, "product:['epp','idp']"},
		{"severity in any case", filterFlags{Severity: []string{"HIGH", "critical", "High"}}, "severity_name:['High','Critical','High']"},
		{"status in any case", filterFlags{Statuses: []string{"NEW", "In_Progress"}}, "status:['new','in_progress']"},
		{"catalog product in any case", filterFlags{Products: []string{"EPP"}}, "product:'epp'"},
		{"unknown product sent as given", filterFlags{Products: []string{"Future-Product"}}, "product:'Future-Product'"},
		{"since", filterFlags{Since: "24h"}, "created_timestamp:>'now-24h'"},
		{
			"or filter is grouped before the join",
			filterFlags{Filter: "a:'1',b:'2'", Products: []string{"epp"}, Statuses: []string{"new"}},
			"(a:'1',b:'2')+product:'epp'+status:'new'",
		},
		{"quotes are escaped", filterFlags{Products: []string{"it's"}}, `product:'it\'s'`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.ff.build()
			if err != nil {
				t.Fatalf("build() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("build() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFilterFlagsBuild_Invalid(t *testing.T) {
	t.Parallel()
	for name, ff := range map[string]filterFlags{
		"status":   {Statuses: []string{"open"}},
		"severity": {Severity: []string{"urgent"}},
		"since":    {Since: "3days"},
		"since 0":  {Since: "0h"},
	} {
		if _, err := ff.build(); err == nil {
			t.Errorf("%s: build() error = nil, want an error", name)
		}
	}
}

func TestReadIDs(t *testing.T) {
	t.Parallel()
	got, err := readIDs([]string{"a", "b"}, strings.NewReader("ignored"))
	if err != nil || strings.Join(got, ",") != "a,b" {
		t.Errorf("readIDs(args) = %v, %v; want a,b", got, err)
	}
	got, err = readIDs([]string{"-"}, strings.NewReader("a\n\n  b  \nc\n"))
	if err != nil || strings.Join(got, ",") != "a,b,c" {
		t.Errorf("readIDs(-) = %v, %v; want a,b,c", got, err)
	}
	if _, err := readIDs([]string{"-"}, strings.NewReader("\n")); err == nil {
		t.Error("readIDs(-) with empty stdin: error = nil, want an error")
	}
}

// run executes the alerts command group with args against h, or with no API
// client when h is nil, and returns stdout.
func run(t *testing.T, h http.Handler, stdin string, args ...string) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	f := &factory.Factory{
		IOStreams: &iostreams.IOStreams{In: io.NopCloser(strings.NewReader(stdin)), Out: &stdout, ErrOut: &stderr},
		FalconClient: func() (*client.CrowdStrikeAPISpecification, error) {
			if h == nil {
				return nil, errors.New("no API client in this test")
			}
			return falcontest.NewClient(t, h), nil
		},
	}
	cmd := NewAlertsCmd(f)
	cmd.SetArgs(args)
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	err := cmd.Execute()
	return stdout.String(), err
}

// runBoth is run, with stderr returned too.
func runBoth(t *testing.T, h http.Handler, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	f := &factory.Factory{
		IOStreams:    &iostreams.IOStreams{In: io.NopCloser(strings.NewReader("")), Out: &stdout, ErrOut: &stderr},
		FalconClient: func() (*client.CrowdStrikeAPISpecification, error) { return falcontest.NewClient(t, h), nil },
	}
	cmd := NewAlertsCmd(f)
	cmd.SetArgs(args)
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	// cli.Run prints the error itself; Cobra must not print it or the usage.
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func TestUpdate_DryRunSendsNothing(t *testing.T) {
	t.Parallel()
	out, err := run(t, nil, "id-1\nid-2\n", "update", "-", "--status", "closed", "--comment", "fp", "--dry-run")
	if err != nil {
		t.Fatalf("update --dry-run error = %v", err)
	}
	for _, want := range []string{"Would update 2 alerts", `update_status="closed"`, `append_comment="fp"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q missing %q", out, want)
		}
	}
}

func TestUpdate_NoChangesFails(t *testing.T) {
	t.Parallel()
	_, err := run(t, nil, "", "update", "id-1")
	if err == nil || !strings.Contains(err.Error(), "no changes given") {
		t.Errorf("update with no flags: error = %v, want 'no changes given'", err)
	}
}

func TestUpdate_ShowInUIFalseIsSent(t *testing.T) {
	t.Parallel()
	out, err := run(t, nil, "", "update", "id-1", "--show-in-ui=false", "--dry-run")
	if err != nil || !strings.Contains(out, `show_in_ui="false"`) {
		t.Errorf("update --show-in-ui=false: out %q, err %v; want show_in_ui=\"false\"", out, err)
	}
}

func TestList_SendsBuiltFilter(t *testing.T) {
	t.Parallel()
	var body struct {
		Filter string `json:"filter"`
		Limit  int    `json:"limit"`
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta": map[string]any{"pagination": map[string]any{"total": 1}},
			"resources": []map[string]any{{
				"composite_id": "cid:ind:x", "product": "epp", "severity_name": "High",
				"status": "new", "display_name": "Test detection", "device": map[string]any{"hostname": "host-1"},
			}},
		})
	})
	out, err := run(t, h, "", "list", "--product", "epp", "--severity", "high", "--limit", "10")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	if body.Filter != "product:'epp'+severity_name:'High'+show_in_ui:true" || body.Limit != 10 {
		t.Errorf("request = %+v, want the shortcut filter and limit 10", body)
	}
	for _, want := range []string{"HOST", "TACTIC", "cid:ind:x", "Test detection", "host-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PRODUCT") {
		t.Errorf("one --product should drop the PRODUCT column:\n%s", out)
	}
}

func TestList_MaxResultsNeedsAll(t *testing.T) {
	t.Parallel()
	_, err := run(t, nil, "", "list", "--max-results", "5")
	if err == nil || !strings.Contains(err.Error(), "needs --all") {
		t.Errorf("list --max-results without --all: error = %v", err)
	}
}

// TestInvalidInputSkipsAPI covers argument and flag errors that must fail
// before the command builds a client. run passes no API client, so any
// attempt to call the API fails with a different error.
func TestInvalidInputSkipsAPI(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"unknown severity", []string{"list", "--severity", "urgent"}, "invalid --severity"},
		{"unknown status", []string{"list", "--status", "open"}, "invalid --status"},
		{"bad --since", []string{"list", "--since", "3days"}, "invalid --since"},
		{"zero limit", []string{"list", "--limit", "0"}, "--limit must be a positive number"},
		{"negative limit", []string{"list", "--limit", "-3"}, "--limit must be a positive number"},
		{"quiet with output", []string{"list", "-q", "--output", "json"}, "none of the others can be"},
		{"query with after", []string{"list", "--query", "x", "--after", "y"}, "none of the others can be"},
		{"aggregate without group-by", []string{"aggregate"}, `required flag(s) "group-by" not set`},
		{"aggregate bad interval", []string{"aggregate", "--group-by", "created_timestamp", "--interval", "fortnight"}, "invalid --interval"},
		{"update assign and unassign", []string{"update", "x", "--assign", "a@example.com", "--unassign"}, "none of the others can be"},
		{"update long comment", []string{"update", "x", "--comment", strings.Repeat("x", 1025)}, "1024 characters"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := run(t, nil, "", tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), "no API client") {
				t.Errorf("command built a client before rejecting its input: %v", err)
			}
		})
	}
}

func TestUpdate_DryRunListsEveryAction(t *testing.T) {
	t.Parallel()
	out, err := run(t, nil, "", "update", "a", "b", "--status", "CLOSED", "--add-tag", "t1,t2", "--comment", "hi", "--show-in-ui=false", "--dry-run")
	if err != nil {
		t.Fatalf("update --dry-run error = %v", err)
	}
	for _, want := range []string{"Would update 2 alerts", `update_status="closed"`, `show_in_ui="false"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "add_tag="); n != 2 {
		t.Errorf("add_tag actions = %d, want one per tag:\n%s", n, out)
	}
}

func TestDetectionsAlias(t *testing.T) {
	t.Parallel()
	cmd := NewAlertsCmd(&factory.Factory{})
	if !cmd.HasAlias("detections") {
		t.Error("alerts command has no detections alias")
	}
}

func TestColumnsFor(t *testing.T) {
	t.Parallel()
	headers := func(cols []Column) string {
		h := make([]string, len(cols))
		for i, c := range cols {
			h[i] = c.Header
		}
		return strings.Join(h, " ")
	}
	common := "CREATED PRODUCT SEVERITY STATUS NAME ASSIGNED ID"
	for _, products := range [][]string{nil, {"epp", "idp"}, {"not-in-catalog"}} {
		if got := headers(columnsFor(products)); got != common {
			t.Errorf("columnsFor(%v) = %q, want %q", products, got, common)
		}
	}
	if got := headers(columnsFor([]string{"CWPP"})); got != "CREATED SEVERITY STATUS NAME CLUSTER NAMESPACE RESOURCE DETECTION_TYPE ASSIGNED ID" {
		t.Errorf("columnsFor(CWPP) = %q", got)
	}
	for _, p := range Products {
		cols := columnsFor([]string{p.Name})
		if cols[len(cols)-1].Header != "ID" {
			t.Errorf("%s: last column = %s, want ID", p.Name, cols[len(cols)-1].Header)
		}
	}
}

func TestCatalogNamesAreUnique(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, p := range Products {
		if seen[p.Name] || p.Description == "" {
			t.Errorf("catalog entry %q is a duplicate or has no description", p.Name)
		}
		seen[p.Name] = true
	}
}

func TestList_LongIDIsNotTruncated(t *testing.T) {
	t.Parallel()
	longID := strings.Repeat("a", 135)
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"total": 1}},
			"resources": []map[string]any{{"composite_id": longID, "display_name": strings.Repeat("n", 80)}},
		})
	})
	out, err := run(t, h, "", "list")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	if !strings.Contains(out, longID) {
		t.Errorf("table truncated the composite ID:\n%s", out)
	}
	if strings.Contains(out, strings.Repeat("n", 80)) {
		t.Errorf("table did not truncate the long name:\n%s", out)
	}
}

func TestList_QuietPrintsOnlyIDs(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"total": 2}},
			"resources": []map[string]any{{"composite_id": "id-1", "name": "x"}, {"composite_id": "id-2", "name": "y"}},
		})
	})
	out, err := run(t, h, "", "list", "-q")
	if err != nil {
		t.Fatalf("list -q error = %v", err)
	}
	if out != "id-1\nid-2\n" {
		t.Errorf("list -q = %q, want the two IDs, one per line", out)
	}
}

func TestList_HintAfterResultsOnStderr(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"total": 500, "after": "tok"}},
			"resources": []map[string]any{{"composite_id": "id-1"}},
		})
	})
	out, errOut, err := runBoth(t, h, "list", "-q")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	if strings.Contains(out, "Showing") || out != "id-1\n" {
		t.Errorf("stdout = %q, want only the data", out)
	}
	if !strings.Contains(errOut, "Showing 1 of about 500 alerts. Next page: --after tok") {
		t.Errorf("stderr = %q, want the next-page hint even when stderr is not a terminal", errOut)
	}
}

func TestList_PageSizeDefault(t *testing.T) {
	t.Setenv("FALCON_PAGE_SIZE", "")
	var body struct {
		Limit int `json:"limit"`
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []any{}})
	})
	if _, err := run(t, h, "", "list"); err != nil {
		t.Fatalf("list error = %v", err)
	}
	if body.Limit != 30 {
		t.Errorf("default limit = %d, want 30", body.Limit)
	}
}

func TestList_PageSizeFromEnv(t *testing.T) {
	t.Setenv("FALCON_PAGE_SIZE", "7")
	var body struct {
		Limit int `json:"limit"`
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []any{}})
	})
	if _, err := run(t, h, "", "list"); err != nil {
		t.Fatalf("list error = %v", err)
	}
	if body.Limit != 7 {
		t.Errorf("limit = %d, want 7 from FALCON_PAGE_SIZE", body.Limit)
	}
	if _, err := run(t, h, "", "list", "--limit", "3"); err != nil {
		t.Fatalf("list --limit error = %v", err)
	}
	if body.Limit != 3 {
		t.Errorf("limit = %d, want 3: --limit wins over FALCON_PAGE_SIZE", body.Limit)
	}
}

// alertsAPI serves the alert entities endpoint with an alert for each
// requested ID in known, the update endpoint with affected as the number of
// alerts changed, and the query endpoint with total matches and full pages.
func alertsAPI(t *testing.T, known map[string]bool, affected, total int) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/alerts/entities/alerts/v2":
			var b struct {
				CompositeIDs []string `json:"composite_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			found := []map[string]any{}
			for _, id := range b.CompositeIDs {
				if known[id] {
					found = append(found, map[string]any{"composite_id": id})
				}
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": found})
		case "/alerts/entities/alerts/v3":
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"meta": map[string]any{"writes": map[string]any{"resources_affected": affected}},
			})
		case "/alerts/queries/alerts/v2":
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			ids := make([]string, 0, limit)
			for i := range limit {
				ids = append(ids, fmt.Sprintf("%s-%d", r.URL.Query().Get("offset"), i))
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"meta":      map[string]any{"pagination": map[string]any{"total": total}},
				"resources": ids,
			})
		default:
			http.NotFound(w, r)
		}
	})
}

func TestGet_UnknownIDFailsAfterPrinting(t *testing.T) {
	t.Parallel()
	h := alertsAPI(t, map[string]bool{"id-1": true}, 0, 0)

	out, errOut, err := runBoth(t, h, "get", "id-1", "nope", "id-1", "--output", "json")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 IDs did not match any alert: nope") {
		t.Fatalf("get error = %v, want ErrIncomplete naming nope", err)
	}
	if !strings.Contains(out, `"composite_id": "id-1"`) {
		t.Errorf("stdout = %s, want the found alert", out)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty: the error names the missing ID", errOut)
	}
}

func TestUpdate_FewerChangedFails(t *testing.T) {
	t.Parallel()
	h := alertsAPI(t, nil, 1, 0)

	out, _, err := runBoth(t, h, "update", "id-1", "nope", "--status", "closed")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 IDs did not match an alert") {
		t.Fatalf("update error = %v, want ErrIncomplete with the count", err)
	}
	if out != "Updated 1 of 2 alerts\n" {
		t.Errorf("stdout = %q, want the count of changed alerts", out)
	}
}

func TestList_QueryAllStopsAtWindowAndFails(t *testing.T) {
	t.Parallel()
	known := map[string]bool{}
	for off := 0; off < 10000; off += 1000 {
		for i := range 1000 {
			known[fmt.Sprintf("%d-%d", off, i)] = true
		}
	}
	h := alertsAPI(t, known, 0, 50000)

	out, errOut, err := runBoth(t, h, "list", "--query", "x", "--all", "-q")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "--query stops at 10000 of about 50000 alerts") {
		t.Fatalf("list error = %v, want ErrIncomplete at the query window", err)
	}
	if n := strings.Count(out, "\n"); n != 10000 {
		t.Errorf("stdout has %d IDs, want the 10000 fetched", n)
	}
	if strings.Contains(errOut, "stops at") || strings.Contains(errOut, "Error:") {
		t.Errorf("stderr = %q, want the truncation reported only by the returned error", errOut)
	}
}

func TestList_QueryAllWithMaxResultsSucceeds(t *testing.T) {
	t.Parallel()
	known := map[string]bool{}
	for i := range 1000 {
		known[fmt.Sprintf("0-%d", i)] = true
	}
	h := alertsAPI(t, known, 0, 50000)

	out, _, err := runBoth(t, h, "list", "--query", "x", "--all", "--max-results", "500", "-q")
	if err != nil {
		t.Fatalf("list error = %v, want nil: --max-results asked to stop", err)
	}
	if n := strings.Count(out, "\n"); n != 500 {
		t.Errorf("stdout has %d IDs, want 500", n)
	}
}
