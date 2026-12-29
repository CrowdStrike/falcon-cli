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

package cloudpolicies

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
)

const (
	rulesPath     = "/cloud-policies/entities/rules/v1"
	overridesPath = "/cloud-policies/entities/rule-overrides/v1"
	ruleUUID      = "11111111-1111-1111-1111-111111111111"
	overrideUUID  = "22222222-2222-2222-2222-222222222222"
)

var (
	rule     = map[string]any{"uuid": ruleUUID, "name": "Public bucket", "severity": 3, "provider": "AWS"}
	override = map[string]any{"uuid": overrideUUID, "rule_id": ruleUUID, "override_type": "disable", "crn": "crn:1", "target_region": "*", "reason": "n/a"}
)

func TestCommands(t *testing.T) {
	t.Parallel()
	api := cmdtest.Routes{
		http.MethodGet + " " + rulesPath:        cmdtest.OK(map[string]any{"resources": []any{rule}}),
		http.MethodPatch + " " + rulesPath:      cmdtest.OK(map[string]any{"resources": []any{rule}}),
		http.MethodDelete + " " + rulesPath:     cmdtest.OK(map[string]any{"resources": []any{}}),
		http.MethodGet + " " + overridesPath:    cmdtest.OK(map[string]any{"resources": []any{override}}),
		http.MethodDelete + " " + overridesPath: cmdtest.OK(map[string]any{"resources": []any{}}),
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "rules get", args: []string{"rules", "get", ruleUUID, "--columns", "uuid,name", "--output", "csv"}, want: "UUID,NAME\n" + ruleUUID + ",Public bucket\n"},
		{name: "rules update", args: []string{"rules", "update", ruleUUID, "--severity", "high", "--yes"}, want: ruleUUID + "\n"},
		{name: "rules delete", args: []string{"rules", "delete", ruleUUID, "-y", "-o", "csv"}, want: "RESULT,ERROR,UUID\ndeleted,," + ruleUUID + "\n"},
		{name: "overrides get", args: []string{"overrides", "get", overrideUUID, "--columns", "uuid,rule_id", "--output", "csv"}, want: "UUID,RULE_ID\n" + overrideUUID + "," + ruleUUID + "\n"},
		{name: "overrides delete", args: []string{"overrides", "delete", overrideUUID, "-y", "-o", "csv"}, want: "RESULT,ERROR,UUID\ndeleted,," + overrideUUID + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := cmdtest.NewEnv(t, api.Handler(t))

			out, _, err := env.Run(NewPoliciesCmd(env.Factory), tt.args...)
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
		{[]string{"rules", "get"}, "requires at least 1 arg(s)"},
		{[]string{"rules", "delete"}, "requires at least 1 arg(s)"},
		{[]string{"rules", "update", "--name", "x"}, "accepts 1 arg(s)"},
		{[]string{"overrides", "get"}, "requires at least 1 arg(s)"},
		{[]string{"overrides", "delete"}, "requires at least 1 arg(s)"},
		{[]string{"rules", "get", "--ids", ruleUUID}, "unknown flag: --ids"},
		{[]string{"rules", "delete", "--ids", ruleUUID}, "unknown flag: --ids"},
		{[]string{"rules", "update", "--id", ruleUUID}, "unknown flag: --id"},
		{[]string{"overrides", "get", "--ids", overrideUUID}, "unknown flag: --ids"},
		{[]string{"overrides", "delete", "--ids", overrideUUID}, "unknown flag: --ids"},
		{[]string{"rules", "get", ruleUUID, "-"}, `"-" reads policy rule UUIDs from stdin`},
		{[]string{"overrides", "get", overrideUUID, "-"}, `"-" reads rule override UUIDs from stdin`},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(NewPoliciesCmd(env.Factory), tt.args...)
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
// even though the UUID is an argument, not a flag.
func TestUpdatePlanNamesTheRule(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
	env := cmdtest.NewEnv(t, rec)

	out, _, err := env.Run(NewPoliciesCmd(env.Factory), "rules", "update", ruleUUID, "--severity", "high", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if want := "Would update policy rule " + ruleUUID + ":\n  severity: High\n"; out != want {
		t.Errorf("plan = %q, want %q", out, want)
	}
	if n := len(rec.Requests("")); n != 0 {
		t.Errorf("sent %d requests, want none", n)
	}
}

// TestGet_StdinAndMissing checks that get reads IDs from stdin with "-", and
// that an ID that matches nothing fails after what the command found.
func TestGet_StdinAndMissing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, group, path, id, noun string
		item                        map[string]any
	}{
		{"rules", "rules", rulesPath, ruleUUID, "policy rule", rule},
		{"overrides", "overrides", overridesPath, overrideUUID, "rule override", override},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{
				http.MethodGet + " " + tt.path: cmdtest.OK(map[string]any{"resources": []any{tt.item}}),
			}.Handler(t))
			env := cmdtest.NewEnv(t, rec)
			env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(tt.id + "\n\nnope\n" + tt.id + "\n"))

			out, _, err := env.Run(NewPoliciesCmd(env.Factory), tt.group, "get", "-", "--columns", "uuid", "--no-headers")
			if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 IDs did not match any "+tt.noun+": nope") {
				t.Fatalf("error = %v, want ErrIncomplete naming nope", err)
			}
			if out != tt.id+"\n" {
				t.Errorf("stdout = %q, want the record found", out)
			}
			reqs := rec.Requests(tt.path)
			if len(reqs) != 1 || strings.Join(reqs[0].Query["ids"], ",") != tt.id+",nope" {
				t.Errorf("requests = %+v, want one with ids %s,nope", reqs, tt.id)
			}
		})
	}
}

// TestDelete_StdinNeedsYes checks that IDs from stdin need --yes.
func TestDelete_StdinNeedsYes(t *testing.T) {
	t.Parallel()
	for _, group := range []string{"rules", "overrides"} {
		t.Run(group, func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)
			env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(ruleUUID + "\n"))

			_, _, err := env.Run(NewPoliciesCmd(env.Factory), group, "delete", "-")
			if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
				t.Fatalf("error = %v, want a refusal that names --yes", err)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

// TestRuleSeverity checks that update takes a severity name in any case and
// sends the API's number, and refuses a number or an unknown name before any
// request.
func TestRuleSeverity(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]float64{"critical": 0, "High": 1, "MEDIUM": 2, "informational": 3} {
		rec := cmdtest.NewRecorder(cmdtest.Routes{
			http.MethodPatch + " " + rulesPath: cmdtest.OK(map[string]any{"resources": []any{rule}}),
		}.Handler(t))
		env := cmdtest.NewEnv(t, rec)
		if _, _, err := env.Run(NewPoliciesCmd(env.Factory), "rules", "update", ruleUUID, "--severity", name, "--yes"); err != nil {
			t.Fatalf("--severity %s: %v", name, err)
		}
		if got := rec.Requests(rulesPath)[0].JSON(t)["severity"]; got != want {
			t.Errorf("--severity %s sent severity %v, want %v", name, got, want)
		}
	}
	for _, sev := range []string{"1", "low"} {
		rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
		env := cmdtest.NewEnv(t, rec)
		_, _, err := env.Run(NewPoliciesCmd(env.Factory), "rules", "update", ruleUUID, "--severity", sev, "--yes")
		if err == nil || !strings.Contains(err.Error(), "invalid --severity") {
			t.Errorf("--severity %s: error = %v, want invalid --severity", sev, err)
		}
		if n := len(rec.Requests("")); n != 0 {
			t.Errorf("--severity %s sent %d requests, want none", sev, n)
		}
	}
}

// TestRulesCreate_ChoiceFlags checks that provider and domain get the case
// the API expects, which is case sensitive.
func TestRulesCreate_ChoiceFlags(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{
		http.MethodPost + " " + rulesPath: cmdtest.OK(map[string]any{"resources": []any{rule}}),
	}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	out, _, err := env.Run(NewPoliciesCmd(env.Factory), "rules", "create", "--name", "n", "--description", "d", "--provider", "azure", "--domain", "runtime", "--yes")
	if err != nil {
		t.Fatal(err)
	}
	if out != ruleUUID+"\n" {
		t.Errorf("stdout = %q, want the new UUID alone", out)
	}
	out, _, err = env.Run(NewPoliciesCmd(env.Factory), "rules", "create", "--name", "n", "--description", "d", "--provider", "aws", "--yes", "-o", "json")
	if err != nil || !strings.Contains(out, `"uuid": "`+ruleUUID+`"`) || !strings.Contains(out, `"name": "Public bucket"`) {
		t.Errorf("-o json: stdout = %q, error %v; want the rule", out, err)
	}
	body := rec.Requests(rulesPath)[0].JSON(t)
	if body["provider"] != "Azure" || body["domain"] != "Runtime" {
		t.Errorf("body = %v, want provider Azure and domain Runtime", body)
	}
}

// TestOverridesDelete_SomeNotFound checks a delete where the API deletes
// some IDs and names the others in a 404, as it does live: a row for each
// ID, and exit 1.
func TestOverridesDelete_SomeNotFound(t *testing.T) {
	t.Parallel()
	const missing = "99999999-9999-4999-8999-999999999999"
	env := cmdtest.NewEnv(t, cmdtest.Routes{
		http.MethodDelete + " " + overridesPath: {Status: http.StatusNotFound, Body: map[string]any{
			"errors":    []any{map[string]any{"code": 404, "message": "rule override ID was not found", "id": missing}},
			"resources": []any{map[string]any{"uuid": overrideUUID}},
		}},
	}.Handler(t))

	out, _, err := env.Run(NewPoliciesCmd(env.Factory), "overrides", "delete", overrideUUID, missing, "--yes", "-o", "csv")
	if err == nil || !strings.Contains(err.Error(), "1 of 2 rule overrides not deleted") {
		t.Errorf("error = %v, want 1 of 2 not deleted", err)
	}
	want := "RESULT,ERROR,UUID\n" +
		"deleted,," + overrideUUID + "\n" +
		"failed,DeleteRuleOverride: rule override ID was not found (HTTP 404)," + missing + "\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

// TestOverridesCreate_Type checks that --type takes the API's override types
// in any case, sends them in lower case, and refuses the old values before any
// request.
func TestOverridesCreate_Type(t *testing.T) {
	t.Parallel()
	create := []string{"overrides", "create", "--rule-id", ruleUUID, "--crn", "crn:1", "--reason", "accept-risk", "--comment", "c", "--yes", "--type"}

	rec := cmdtest.NewRecorder(cmdtest.Routes{
		http.MethodPost + " " + overridesPath: cmdtest.OK(map[string]any{"resources": []any{overrideUUID}}),
	}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	out, _, err := env.Run(NewPoliciesCmd(env.Factory), append(create, "Suppression")...)
	if err != nil {
		t.Fatal(err)
	}
	if out != overrideUUID+"\n" {
		t.Errorf("stdout = %q, want the new UUID alone", out)
	}
	overrides, _ := rec.Requests(overridesPath)[0].JSON(t)["overrides"].([]any)
	if len(overrides) != 1 {
		t.Fatalf("overrides = %v, want one", overrides)
	}
	if o, _ := overrides[0].(map[string]any); o["override_type"] != "suppression" {
		t.Errorf("override = %v, want override_type suppression", o)
	}

	for _, old := range []string{"disabled", "severity_change"} {
		rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
		env := cmdtest.NewEnv(t, rec)
		_, _, err := env.Run(NewPoliciesCmd(env.Factory), append(create, old)...)
		if err == nil || !strings.Contains(err.Error(), "invalid --type") {
			t.Errorf("--type %s: error = %v, want invalid --type", old, err)
		}
		if n := len(rec.Requests("")); n != 0 {
			t.Errorf("--type %s sent %d requests, want none", old, n)
		}
	}
}
