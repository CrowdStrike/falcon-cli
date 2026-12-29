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

// TestCreate_ChoiceFlags checks the default values create sends, that a
// value in another case gets the API's case, and that a value the API
// doesn't take is refused before any request.
func TestCreate_ChoiceFlags(t *testing.T) {
	t.Parallel()
	routes := cmdtest.Routes{http.MethodPost + " " + entitiesPath: cmdtest.OK(map[string]any{"resources": []string{ruleID}})}
	for _, tt := range []struct {
		args []string
		want map[string]string
	}{
		{nil, map[string]string{"suppression_reason": "false-positive", "scope_type": "all_assets", "rule_selection_type": "rule_selection_filter", "domain": "CSPM", "subdomain": "IOM"}},
		{[]string{"--reason", "Accept-Risk", "--scope-type", "ASSET_FILTER"}, map[string]string{"suppression_reason": "accept-risk", "scope_type": "asset_filter"}},
	} {
		rec := cmdtest.NewRecorder(routes.Handler(t))
		env := cmdtest.NewEnv(t, rec)
		out, _, err := env.Run(NewSuppressionCmd(env.Factory), append([]string{"create", "--name", "n", "--yes"}, tt.args...)...)
		if err != nil {
			t.Fatalf("%v: %v", tt.args, err)
		}
		if out != ruleID+"\n" {
			t.Errorf("%v: stdout = %q, want the new ID alone", tt.args, out)
		}
		body := rec.Requests(entitiesPath)[0].JSON(t)
		for k, v := range tt.want {
			if body[k] != v {
				t.Errorf("%v: body[%s] = %v, want %s", tt.args, k, body[k], v)
			}
		}
	}

	rec := cmdtest.NewRecorder(routes.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	_, _, err := env.Run(NewSuppressionCmd(env.Factory), "create", "--name", "n", "--reason", "false_positive", "--yes")
	if err == nil || !strings.Contains(err.Error(), `invalid --reason "false_positive": use one of false-positive, accept-risk, compensating-control`) {
		t.Errorf("--reason false_positive: error = %v", err)
	}
	if n := len(rec.Requests("")); n != 0 {
		t.Errorf("sent %d requests, want none", n)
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
