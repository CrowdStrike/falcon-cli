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

package suppression

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
)

const (
	entitiesPath = "/cloud-policies/entities/suppression-rules/v1"
	ruleID       = "s1"
)

var rule = map[string]any{"id": ruleID, "name": "Allow public S3", "description": "known", "disabled": false}

func TestCommands(t *testing.T) {
	t.Parallel()
	api := cmdtest.Routes{
		http.MethodGet + " " + entitiesPath:    cmdtest.OK(map[string]any{"resources": []any{rule}}),
		http.MethodPatch + " " + entitiesPath:  cmdtest.OK(map[string]any{"resources": []any{rule}}),
		http.MethodDelete + " " + entitiesPath: cmdtest.OK(map[string]any{"resources": []any{}}),
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "get", args: []string{"get", ruleID, "--output", "csv"}, want: "NAME,DESCRIPTION,STATUS,CREATED,ID\nAllow public S3,known,enabled,,s1\n"},
		{name: "update", args: []string{"update", ruleID, "--description", "known", "--yes"}, want: "s1\n"},
		{name: "delete", args: []string{"delete", ruleID, "-y", "-o", "csv"}, want: "RESULT,ERROR,ID\ndeleted,," + ruleID + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := cmdtest.NewEnv(t, api.Handler(t))

			out, _, err := env.Run(NewSuppressionCmd(env.Factory), tt.args...)
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if out != tt.want {
				t.Errorf("stdout = %q, want %q", out, tt.want)
			}
		})
	}
}

func TestRequiredInputSkipsAPI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		args    []string
		wantErr string
	}{
		{[]string{"get"}, "requires at least 1 arg(s)"},
		{[]string{"delete"}, "requires at least 1 arg(s)"},
		{[]string{"update", "--name", "x"}, "accepts 1 arg(s)"},
		{[]string{"get", "--ids", ruleID}, "unknown flag: --ids"},
		{[]string{"delete", "--ids", ruleID}, "unknown flag: --ids"},
		{[]string{"update", "--id", ruleID}, "unknown flag: --id"},
		{[]string{"get", ruleID, "-"}, `"-" reads suppression rule IDs from stdin`},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(NewSuppressionCmd(env.Factory), tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

// TestUpdatePlanNamesTheRule checks that the plan of an update names the rule
// even though the ID is an argument, not a flag.
func TestUpdatePlanNamesTheRule(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
	env := cmdtest.NewEnv(t, rec)

	out, _, err := env.Run(NewSuppressionCmd(env.Factory), "update", ruleID, "--description", "known", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if want := "Would update suppression rule s1:\n  description: known\n"; out != want {
		t.Errorf("plan = %q, want %q", out, want)
	}
	if n := len(rec.Requests("")); n != 0 {
		t.Errorf("sent %d requests, want none", n)
	}
}

// TestGet_StdinAndMissing checks that get reads IDs from stdin with "-", and
// that an ID that matches no rule fails after the rules it found.
func TestGet_StdinAndMissing(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{
		http.MethodGet + " " + entitiesPath: cmdtest.OK(map[string]any{"resources": []any{rule}}),
	}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(ruleID + "\n\nnope\n" + ruleID + "\n"))

	out, _, err := env.Run(NewSuppressionCmd(env.Factory), "get", "-", "--columns", "id", "--no-headers")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 IDs did not match any suppression rule: nope") {
		t.Fatalf("error = %v, want ErrIncomplete naming nope", err)
	}
	if out != ruleID+"\n" {
		t.Errorf("stdout = %q, want the rule found", out)
	}
	reqs := rec.Requests(entitiesPath)
	if len(reqs) != 1 || strings.Join(reqs[0].Query["ids"], ",") != ruleID+",nope" {
		t.Errorf("requests = %+v, want one with ids %s,nope", reqs, ruleID)
	}
}

// TestDelete_StdinNeedsYes checks that IDs from stdin need --yes.
func TestDelete_StdinNeedsYes(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(ruleID + "\n"))

	_, _, err := env.Run(NewSuppressionCmd(env.Factory), "delete", "-")
	if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
		t.Fatalf("error = %v, want a refusal that names --yes", err)
	}
	if n := len(rec.Requests("")); n != 0 {
		t.Errorf("sent %d requests, want none", n)
	}
}

// TestCreate_Body checks the body create sends: the types follow from the
// filter flags, each flag goes to its field, values get the API's case, and
// severities are the API's numbers.
func TestCreate_Body(t *testing.T) {
	t.Parallel()
	routes := cmdtest.Routes{http.MethodPost + " " + entitiesPath: cmdtest.OK(map[string]any{"resources": []string{ruleID}})}
	for _, tt := range []struct {
		name string
		args []string
		want string // the body, as JSON with sorted keys
	}{
		{
			name: "rules only",
			args: []string{"--rule-name", "a,b", "--rule-name", "c", "--rule-severity", "Critical,medium", "--rule-origin", "custom", "--rule-provider", "aws"},
			want: `{"domain":"CSPM","name":"n","rule_selection_filter":{"rule_ids":null,"rule_names":["a","b","c"],"rule_origins":["Custom"],"rule_providers":["AWS"],"rule_resource_type_names":null,"rule_risk_factors":null,"rule_services":null,"rule_severities":["0","2"]},"rule_selection_type":"rule_selection_filter","scope_type":"all_assets","subdomain":"IOM","suppression_reason":"false-positive"}`,
		},
		{
			name: "scope only",
			args: []string{"--cloud-provider", "AWS", "--account-id", "000000000000", "--region", "us-east-1", "--tag", "env=dev", "--reason", "Accept-Risk", "--comment", "why", "--expiration-date", "2027-06-30"},
			want: `{"domain":"CSPM","name":"n","rule_selection_type":"all_rules","scope_asset_filter":{"account_ids":["000000000000"],"cloud_group_ids":null,"cloud_providers":["aws"],"regions":["us-east-1"],"resource_ids":null,"resource_names":null,"resource_types":null,"service_categories":null,"tags":["env=dev"]},"scope_type":"asset_filter","subdomain":"IOM","suppression_comment":"why","suppression_expiration_date":"2027-06-30T23:59:59Z","suppression_reason":"accept-risk"}`,
		},
		{
			name: "both",
			args: []string{"--rule-id", "r1", "--resource-type", "AWS::EC2::Instance", "--expiration-date", "2027-06-30T12:00:00+02:00"},
			want: `{"domain":"CSPM","name":"n","rule_selection_filter":{"rule_ids":["r1"],"rule_names":null,"rule_origins":null,"rule_providers":null,"rule_resource_type_names":null,"rule_risk_factors":null,"rule_services":null,"rule_severities":null},"rule_selection_type":"rule_selection_filter","scope_asset_filter":{"account_ids":null,"cloud_group_ids":null,"cloud_providers":null,"regions":null,"resource_ids":null,"resource_names":null,"resource_types":["AWS::EC2::Instance"],"service_categories":null,"tags":null},"scope_type":"asset_filter","subdomain":"IOM","suppression_expiration_date":"2027-06-30T12:00:00+02:00","suppression_reason":"false-positive"}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(routes.Handler(t))
			env := cmdtest.NewEnv(t, rec)
			out, _, err := env.Run(NewSuppressionCmd(env.Factory), append([]string{"create", "--name", "n", "--yes"}, tt.args...)...)
			if err != nil {
				t.Fatal(err)
			}
			if out != ruleID+"\n" {
				t.Errorf("stdout = %q, want the new ID alone", out)
			}
			got, err := json.Marshal(rec.Requests(entitiesPath)[0].JSON(t))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("body =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// TestCreate_DryRunPlan checks that the plan of a dry run lists the filter
// values, and sends nothing.
func TestCreate_DryRunPlan(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	out, _, err := env.Run(NewSuppressionCmd(env.Factory), "create", "--name", "n", "--rule-severity", "high", "--region", "us-east-1,us-west-2", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`Would create suppression rule "n"`, "rule-severity: High", "region: us-east-1, us-west-2"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan = %q, want it to contain %q", out, want)
		}
	}
	if n := len(rec.Requests("")); n != 0 {
		t.Errorf("sent %d requests, want none", n)
	}
}

// TestCreate_InvalidInputSkipsAPI checks the usage errors of create, which
// come before any request.
func TestCreate_InvalidInputSkipsAPI(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		args    []string
		wantErr string
	}{
		{nil, "give at least one rule filter (--rule-*) or scope filter flag"},
		{[]string{"--reason", "false_positive", "--region", "x"}, `invalid --reason "false_positive": use one of false-positive, accept-risk, compensating-control`},
		{[]string{"--rule-severity", "low"}, `invalid --rule-severity "low"`},
		{[]string{"--cloud-provider", "ibm"}, `invalid --cloud-provider "ibm"`},
		{[]string{"--rule-origin", "builtin"}, `invalid --rule-origin "builtin"`},
		{[]string{"--tag", "env"}, `invalid --tag "env": use key=value`},
		{[]string{"--tag", "=dev"}, `invalid --tag "=dev": use key=value`},
		{[]string{"--region", "x", "--expiration-date", "30/06/2027"}, "invalid --expiration-date"},
		{[]string{"--region", "x", "--scope-type", "all_assets"}, "unknown flag: --scope-type"},
		{[]string{"--region", "x", "--rule-selection-type", "all_rules"}, "unknown flag: --rule-selection-type"},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)
			_, _, err := env.Run(NewSuppressionCmd(env.Factory), append([]string{"create", "--name", "n", "--yes"}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want %q", err, tt.wantErr)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

// TestUpdate_SendsOnlySetFlags checks that update with only --name sends the
// ID and the name, and no field it would clear: not the description or
// comment, and not the filters or their types.
func TestUpdate_SendsOnlySetFlags(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{
		http.MethodPatch + " " + entitiesPath: cmdtest.OK(map[string]any{"resources": []any{map[string]any{"id": ruleID}}}),
	}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	if _, _, err := env.Run(NewSuppressionCmd(env.Factory), "update", ruleID, "--name", "new", "--yes"); err != nil {
		t.Fatal(err)
	}
	body := rec.Requests(entitiesPath)[0].JSON(t)
	if len(body) != 2 || body["id"] != ruleID || body["name"] != "new" {
		t.Errorf("body = %v, want only id and name", body)
	}
}
