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
	"io"
	"net/http"
	"strings"
	"testing"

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
		{"severity is normalised", filterFlags{Severity: []string{"HIGH", "critical"}}, "severity_name:['High','Critical']"},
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
	for _, want := range []string{"PRODUCT", "cid:ind:x", "Test detection", "host-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestList_MaxResultsNeedsAll(t *testing.T) {
	t.Parallel()
	_, err := run(t, nil, "", "list", "--max-results", "5")
	if err == nil || !strings.Contains(err.Error(), "needs --all") {
		t.Errorf("list --max-results without --all: error = %v", err)
	}
}

func TestDetectionsAlias(t *testing.T) {
	t.Parallel()
	cmd := NewAlertsCmd(&factory.Factory{})
	if !cmd.HasAlias("detections") {
		t.Error("alerts command has no detections alias")
	}
}
