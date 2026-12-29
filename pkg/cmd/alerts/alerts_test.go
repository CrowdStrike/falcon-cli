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
	"sync"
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
	return runAs(t, h, streams{}, args...)
}

// streams says what the command's streams report: a terminal on stdout, or
// an AI agent (AI_AGENT set).
type streams struct {
	stdoutTTY bool
	agent     bool
}

// runAs is runBoth with the streams reporting s.
func runAs(t *testing.T, h http.Handler, s streams, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	ios := &iostreams.IOStreams{In: io.NopCloser(strings.NewReader("")), Out: &stdout, ErrOut: &stderr}
	ios.SetStdoutTTY(s.stdoutTTY)
	ios.SetAgent(s.agent)
	f := &factory.Factory{
		IOStreams:    ios,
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

func TestUpdate_NoChangesFails(t *testing.T) {
	t.Parallel()
	_, err := run(t, nil, "", "update", "id-1")
	if err == nil || !strings.Contains(err.Error(), "no changes given") {
		t.Errorf("update with no flags: error = %v, want 'no changes given'", err)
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
		{"unknown output format", []string{"list", "--output", "josn"}, `invalid argument "josn" for "-o, --output"`},
		{"-q is not a flag yet", []string{"list", "-q"}, "unknown shorthand flag: 'q'"},
		{"stray argument", []string{"list", "--output", "json", "abc"}, `unknown command "abc"`},
		{"ids is not an output format", []string{"list", "--output", "ids"}, `invalid argument "ids"`},
		{"update from stdin needs --yes", []string{"update", "-", "--status", "closed"}, "re-run with --yes"},
		{"all with limit", []string{"list", "--all", "--limit", "5"}, "--all and --limit can't be used together"},
		{"removed --after", []string{"list", "--after", "y"}, "unknown flag: --after"},
		{"removed --max-results", []string{"list", "--all", "--max-results", "5"}, "unknown flag: --max-results"},
		{"aggregate without group-by", []string{"aggregate"}, `required flag(s) "group-by" not set`},
		{"aggregate bad interval", []string{"aggregate", "--group-by", "created_timestamp", "--interval", "fortnight"}, "invalid --interval"},
		{"update assign and unassign", []string{"update", "x", "--assign", "a@example.com", "--unassign"}, "none of the others can be"},
		{"update long comment", []string{"update", "x", "--comment", strings.Repeat("x", 1025)}, "1024 characters"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := run(t, nil, "id-1\nid-2\n", tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), "no API client") {
				t.Errorf("command built a client before rejecting its input: %v", err)
			}
		})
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
	common := "CREATED PRODUCT SEVERITY STATUS NAME ASSIGNED COMPOSITE_ID"
	for _, products := range [][]string{nil, {"epp", "idp"}, {"not-in-catalog"}} {
		if got := headers(columnsFor(products)); got != common {
			t.Errorf("columnsFor(%v) = %q, want %q", products, got, common)
		}
	}
	if got := headers(columnsFor([]string{"CWPP"})); got != "CREATED SEVERITY STATUS NAME CLUSTER NAMESPACE RESOURCE DETECTION_TYPE ASSIGNED COMPOSITE_ID" {
		t.Errorf("columnsFor(CWPP) = %q", got)
	}
	for _, p := range Products {
		cols := columnsFor([]string{p.Name})
		if cols[len(cols)-1].Header != "COMPOSITE_ID" {
			t.Errorf("%s: last column = %s, want COMPOSITE_ID", p.Name, cols[len(cols)-1].Header)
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

// TestList_HintForTerminalsAndAgents checks that the "Showing N of about M"
// hint goes to stderr when stdout is a terminal or an AI agent runs the
// command, that a pipe gets none, and that it never goes to stdout.
func TestList_HintForTerminalsAndAgents(t *testing.T) {
	t.Parallel()
	// The combined endpoint has 500 matches and serves pages as large as
	// the request asks for.
	morePages := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Limit int `json:"limit"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		ids := make([]map[string]any, min(b.Limit, 500))
		for i := range ids {
			ids[i] = map[string]any{"composite_id": fmt.Sprintf("id-%d", i)}
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"total": 500}},
			"resources": ids,
		})
	})
	// The query endpoint has 50000 matches, more than the 10000 window.
	known := map[string]bool{}
	for off := 0; off < 10000; off += 1000 {
		for i := range 1000 {
			known[fmt.Sprintf("%d-%d", off, i)] = true
		}
	}
	overWindow := alertsAPI(t, known, 0, 50000)

	const windowErr = "--query matches about 50000 alerts and can read only the first 10000, so "
	tests := []struct {
		name       string
		h          http.Handler
		streams    streams
		args       []string
		wantErr    string // substring of the returned error, which cli.Run prints to stderr
		wantLines  int    // IDs on stdout
		wantErrOut string // substring of stderr; empty means stderr must be empty
	}{
		{
			name: "terminal, more match", h: morePages, streams: streams{stdoutTTY: true}, args: []string{"list", "--limit", "2", "--columns", "composite_id", "--no-headers"},
			wantLines: 2, wantErrOut: "Showing 2 of about 500 alerts. Use --limit for more, or --all for every one.",
		},
		{name: "pipe, more match", h: morePages, args: []string{"list", "--limit", "2", "--columns", "composite_id", "--no-headers"}, wantLines: 2},
		{
			name: "agent, more match", h: morePages, streams: streams{agent: true}, args: []string{"list", "--limit", "2", "--output", "jsonl"},
			wantLines: 2, wantErrOut: "Showing 2 of about 500 alerts. Use --limit for more, or --all for every one.",
		},
		{name: "agent, all", h: morePages, streams: streams{agent: true}, args: []string{"list", "--all", "--output", "jsonl"}, wantLines: 500},
		{name: "terminal, every match returned", h: morePages, streams: streams{stdoutTTY: true}, args: []string{"list", "--limit", "600", "--columns", "composite_id", "--no-headers"}, wantLines: 500},
		{name: "terminal, all", h: morePages, streams: streams{stdoutTTY: true}, args: []string{"list", "--all", "--columns", "composite_id", "--no-headers"}, wantLines: 500},
		{
			name: "terminal, query with more matches", h: overWindow, streams: streams{stdoutTTY: true}, args: []string{"list", "--query", "x", "--limit", "5", "--columns", "composite_id", "--no-headers"},
			wantLines: 5, wantErrOut: "Showing 5 of about 50000 alerts. Use --limit (up to 10000) for more, or narrow the filter.",
		},
		{name: "pipe, query with more matches", h: overWindow, args: []string{"list", "--query", "x", "--limit", "5", "--columns", "composite_id", "--no-headers"}, wantLines: 5},
		{
			name: "terminal, query all past the window", h: overWindow, streams: streams{stdoutTTY: true}, args: []string{"list", "--query", "x", "--all", "--columns", "composite_id", "--no-headers"},
			wantErr: windowErr, wantLines: 0,
		},
		{
			name: "pipe, query all past the window", h: overWindow, args: []string{"list", "--query", "x", "--all", "--columns", "composite_id", "--no-headers"},
			wantErr: windowErr, wantLines: 0,
		},
		{
			name: "pipe, query limit past the window", h: overWindow, args: []string{"list", "--query", "x", "--limit", "20000", "--columns", "composite_id", "--no-headers"},
			wantErr: windowErr, wantLines: 0,
		},
		{name: "pipe, query limit at the window", h: overWindow, args: []string{"list", "--query", "x", "--limit", "10000", "--columns", "composite_id", "--no-headers"}, wantLines: 10000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, errOut, err := runAs(t, tt.h, tt.streams, tt.args...)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("list error = %v", err)
			case tt.wantErr != "" && (!errors.Is(err, cmdutil.ErrPastMaxResults) || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("list error = %v, want ErrPastMaxResults with %q whether or not stdout is a terminal", err, tt.wantErr)
			}
			if n := strings.Count(out, "\n"); n != tt.wantLines {
				t.Errorf("stdout has %d lines, want %d", n, tt.wantLines)
			}
			for _, s := range []string{"Showing", "--limit", "--all", "warning", "free-text"} {
				if strings.Contains(out, s) {
					t.Errorf("stdout contains hint text %q", s)
				}
			}
			if tt.wantErrOut == "" {
				if errOut != "" {
					t.Errorf("stderr = %q, want empty", errOut)
				}
			} else if !strings.Contains(errOut, tt.wantErrOut) {
				t.Errorf("stderr = %q, want %q", errOut, tt.wantErrOut)
			}
		})
	}
}

// TestList_LargeWalkWarnsAndGoesOn checks that a walk of more than 10000
// alerts needs no confirmation: --all is enough. It warns once on stderr,
// before the second page, and returns every alert with exit status 0.
func TestList_LargeWalkWarnsAndGoesOn(t *testing.T) {
	t.Parallel()
	// Two pages of the requested size, while the API reports 1623381 matches.
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Limit int    `json:"limit"`
			After string `json:"after"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		ids := make([]map[string]any, b.Limit)
		for i := range ids {
			ids[i] = map[string]any{"composite_id": fmt.Sprintf("%s-%d", b.After, i)}
		}
		next := ""
		if b.After == "" {
			next = "page-2"
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"total": 1623381, "after": next}},
			"resources": ids,
		})
	})

	tests := []struct {
		name       string
		args       []string
		wantLines  int
		wantErrOut string // empty means stderr must be empty
	}{
		{
			name: "all", args: []string{"list", "--all", "--columns", "composite_id", "--no-headers"}, wantLines: 2000,
			wantErrOut: "warning: fetching about 1623381 alerts; press Ctrl-C to stop, or narrow the filter\n",
		},
		{
			name: "large limit", args: []string{"list", "--limit", "20000", "--columns", "composite_id", "--no-headers"}, wantLines: 2000,
			wantErrOut: "warning: fetching about 20000 alerts; press Ctrl-C to stop, or narrow the filter\n",
		},
		{name: "limit at the threshold", args: []string{"list", "--limit", "10000", "--columns", "composite_id", "--no-headers"}, wantLines: 2000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, errOut, err := runBoth(t, h, tt.args...)
			if err != nil {
				t.Fatalf("list error = %v, want nil: a large read needs no confirmation", err)
			}
			if n := strings.Count(out, "\n"); n != tt.wantLines {
				t.Errorf("stdout has %d lines, want %d", n, tt.wantLines)
			}
			if errOut != tt.wantErrOut {
				t.Errorf("stderr = %q, want %q", errOut, tt.wantErrOut)
			}
		})
	}
}

func TestList_HasNoYesFlag(t *testing.T) {
	t.Parallel()
	_, err := run(t, nil, "", "list", "--all", "--yes")
	if err == nil || !strings.Contains(err.Error(), "unknown flag: --yes") {
		t.Errorf("list --yes: error = %v, want unknown flag: --yes is only for writes", err)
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

// TestUpdate_UnknownIDFailsAfterUpdating checks that an ID that matches no
// alert is a partial result: the known alert is updated and reported, then
// the command fails with ErrIncomplete.
func TestUpdate_UnknownIDFailsAfterUpdating(t *testing.T) {
	t.Parallel()
	h := alertsAPI(t, map[string]bool{"id-1": true}, 1, 0)

	out, _, err := runBoth(t, h, "update", "id-1", "nope", "--status", "closed", "--yes", "--output", "csv")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 alerts updated") {
		t.Fatalf("update error = %v, want ErrIncomplete with the count", err)
	}
	for _, want := range []string{",updated,,id-1", ",not found,,nope"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
}

// TestList_QueryPastTheWindowFailsFast checks that --query asking for more
// alerts than the 10000 window fails after the first ID page, before it
// fetches any alert, because it could never return them all.
func TestList_QueryPastTheWindowFailsFast(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var paths []string
	api := alertsAPI(t, nil, 0, 50000)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		api.ServeHTTP(w, r)
	})

	for _, args := range [][]string{{"--all"}, {"--limit", "10001"}} {
		mu.Lock()
		paths = nil
		mu.Unlock()
		out, errOut, err := runBoth(t, h, append([]string{"list", "--query", "x", "--columns", "composite_id", "--no-headers"}, args...)...)
		flag := "--all"
		if args[0] == "--limit" {
			flag = "--limit " + args[1]
		}
		want := "--query matches about 50000 alerts and can read only the first 10000, so " + flag + " can't return them. " +
			"Add --since, --product or --filter to narrow the search, or set --limit to 10000 or less"
		if !errors.Is(err, cmdutil.ErrPastMaxResults) || err.Error() != want {
			t.Fatalf("%v: list error = %v, want ErrPastMaxResults: %q", args, err, want)
		}
		if out != "" || errOut != "" {
			t.Errorf("%v: stdout = %q, stderr = %q; want both empty", args, out, errOut)
		}
		if len(paths) != 1 || paths[0] != "/alerts/queries/alerts/v2" {
			t.Errorf("%v: requests = %v, want only the first ID page", args, paths)
		}
	}
}

// TestAggregate_Table checks the table of aggregate: VALUE and COUNT, with
// --columns and --no-headers.
func TestAggregate_Table(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{
			"name":    "product",
			"buckets": []map[string]any{{"label": "epp", "count": 10}, {"label": "idp", "count": 3}},
		}}})
	})
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"-o", "csv"}, "VALUE,COUNT\nepp,10\nidp,3\n"},
		{[]string{"--columns", "value", "--no-headers"}, "epp\nidp\n"},
	} {
		out, _, err := runBoth(t, h, append([]string{"aggregate", "--group-by", "product"}, tt.args...)...)
		if err != nil || out != tt.want {
			t.Errorf("%v: stdout = %q, error %v; want %q", tt.args, out, err, tt.want)
		}
	}
}
