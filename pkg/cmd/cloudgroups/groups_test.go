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

package cloudgroups

import (
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
)

const (
	combinedPath = "/cloud-security/combined/cloud-groups/v1"
	entitiesPath = "/cloud-security/entities/cloud-groups/v1"
	groupID      = "660e8400-e29b-41d4-a716-446655440001"
)

var group = map[string]any{"id": groupID, "name": "prod", "description": "Production", "environment": "prod", "business_unit": "web"}

func TestCommands(t *testing.T) {
	t.Parallel()
	api := cmdtest.Routes{
		http.MethodGet + " " + combinedPath:    cmdtest.OK(map[string]any{"resources": []any{group}, "meta": map[string]any{"pagination": map[string]any{"total": 1}}}),
		http.MethodGet + " " + entitiesPath:    cmdtest.OK(map[string]any{"resources": []any{group}}),
		http.MethodPost + " " + entitiesPath:   cmdtest.OK(map[string]any{"resources": []string{groupID}}),
		http.MethodDelete + " " + entitiesPath: cmdtest.OK(map[string]any{"resources": []string{groupID}}),
	}
	const row = "ID,NAME,DESCRIPTION,ENVIRONMENT,BUSINESS_UNIT\n" + groupID + ",prod,Production,prod,web\n"

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "list", args: []string{"list", "--output", "csv"}, want: row},
		{name: "get", args: []string{"get", "--ids", groupID, "--output", "csv"}, want: row},
		{name: "create", args: []string{"create", "--name", "prod", "--yes"}, want: "Created cloud group: " + groupID + "\n"},
		{name: "delete", args: []string{"delete", "--ids", groupID, "-y"}, want: "Deleted 1 cloud group(s)\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := cmdtest.NewEnv(t, api.Handler(t))

			out, _, err := env.Run(NewGroupsCmd(env.Factory), tt.args...)
			if err != nil {
				t.Fatalf("%s error = %v", tt.name, err)
			}
			if out != tt.want {
				t.Errorf("stdout =\n%s\nwant\n%s", out, tt.want)
			}
		})
	}
}

func TestRequiredFlagsSkipAPI(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"create"}, {"get"}, {"delete"}} {
		t.Run(args[0], func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(NewGroupsCmd(env.Factory), args...)
			if err == nil || !strings.Contains(err.Error(), "required flag(s)") {
				t.Fatalf("error = %v, want a required flag error", err)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

// TestWritesNeedConfirmation checks the write rules on every write command:
// a script without --yes is refused before any request, and --dry-run
// prints the plan and sends nothing.
func TestWritesNeedConfirmation(t *testing.T) {
	t.Parallel()
	writes := map[string][]string{
		"create": {"create", "--name", "prod", "--environment", "dev"},
		"update": {"update", "--id", groupID, "--name", "renamed"},
		"delete": {"delete", "--ids", groupID},
	}
	for name, args := range writes {
		t.Run(name+" without --yes", func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(NewGroupsCmd(env.Factory), args...)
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

			out, _, err := env.Run(NewGroupsCmd(env.Factory), append(args, "--dry-run")...)
			if err != nil {
				t.Fatalf("--dry-run error = %v", err)
			}
			if !strings.HasPrefix(out, "Would ") {
				t.Errorf("stdout = %q, want the plan", out)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}

	// The plan names every value the request sends.
	env := cmdtest.NewEnv(t, cmdtest.Routes{}.Handler(t))
	out, _, err := env.Run(NewGroupsCmd(env.Factory), "create", "--name", "prod", "--environment", "dev", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if want := "Would create a cloud group:\n  name: prod\n  environment: dev\n"; out != want {
		t.Errorf("plan = %q, want %q", out, want)
	}
}
