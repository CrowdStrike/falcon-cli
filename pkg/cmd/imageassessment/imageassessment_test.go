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

package imageassessment

import (
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
)

const (
	policiesPath = "/container-security/entities/image-assessment-policies/v1"
	policyID     = "880e8400-e29b-41d4-a716-446655440003"
)

func TestCommands(t *testing.T) {
	t.Parallel()
	policy := map[string]any{"policy_id": policyID, "name": "prod"}
	api := cmdtest.Routes{
		http.MethodPatch + " " + policiesPath:  cmdtest.OK(map[string]any{"resources": []any{policy}}),
		http.MethodDelete + " " + policiesPath: cmdtest.OK(map[string]any{"resources": []any{}}),
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "update", args: []string{"update", policyID, "--name", "prod", "-y"}, want: policyID + "\n"},
		{name: "delete", args: []string{"delete", policyID, "-y", "-o", "csv"}, want: "RESULT,ERROR,POLICY_ID\ndeleted,," + policyID + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(api.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			out, _, err := env.Run(NewImageAssessmentCmd(env.Factory), tt.args...)
			if err != nil {
				t.Fatal(err)
			}
			if out != tt.want {
				t.Errorf("stdout = %q, want %q", out, tt.want)
			}
			reqs := rec.Requests(policiesPath)
			if len(reqs) != 1 || strings.Join(reqs[0].Query["id"], ",") != policyID {
				t.Errorf("requests = %+v, want one with id %s", reqs, policyID)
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
		{[]string{"create"}, "required flag(s)"},
		{[]string{"create", "extra"}, "unknown command"},
		{[]string{"update"}, "accepts 1 arg(s)"},
		{[]string{"delete"}, "accepts 1 arg(s)"},
		{[]string{"delete", policyID, "other"}, "accepts 1 arg(s)"},
		{[]string{"update", "--name", "x"}, "accepts 1 arg(s)"},
		{[]string{"update", policyID, "false"}, "accepts 1 arg(s)"},
		{[]string{"update", "--id", policyID}, "unknown flag: --id"},
		{[]string{"delete", "--id", policyID}, "unknown flag: --id"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(NewImageAssessmentCmd(env.Factory), tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

// TestWritesNeedConfirmation checks that a write in a script without --yes
// is refused before any request, and that --dry-run prints the plan, with
// the policy ID, and sends nothing.
func TestWritesNeedConfirmation(t *testing.T) {
	t.Parallel()
	writes := map[string][]string{
		"update": {"update", policyID, "--name", "renamed"},
		"delete": {"delete", policyID},
	}
	for name, args := range writes {
		t.Run(name+" without --yes", func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(NewImageAssessmentCmd(env.Factory), args...)
			if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
				t.Fatalf("error = %v, want a refusal that names --yes", err)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
		t.Run(name+" --dry-run", func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			out, _, err := env.Run(NewImageAssessmentCmd(env.Factory), append(args, "--dry-run")...)
			if err != nil {
				t.Fatalf("--dry-run error = %v", err)
			}
			if !strings.HasPrefix(out, "Would "+name+" image assessment policy "+policyID) {
				t.Errorf("stdout = %q, want the plan with the policy ID", out)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

// TestUpdate_SendsOnlySetFlags checks that update sends the flags the user
// set and no other field, so a rename doesn't enable a disabled policy.
func TestUpdate_SendsOnlySetFlags(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{
		http.MethodPatch + " " + policiesPath: cmdtest.OK(map[string]any{"resources": []any{map[string]any{"policy_id": policyID}}}),
	}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	if _, _, err := env.Run(NewImageAssessmentCmd(env.Factory), "update", policyID, "--name", "renamed", "--yes"); err != nil {
		t.Fatal(err)
	}
	reqs := rec.Requests(policiesPath)
	if len(reqs) != 1 || reqs[0].Query.Get("id") != policyID {
		t.Fatalf("requests = %v, want one PATCH for %s", reqs, policyID)
	}
	if body := reqs[0].JSON(t); len(body) != 1 || body["name"] != "renamed" {
		t.Errorf("body = %v, want only name", body)
	}
}
