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
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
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
	const row = "NAME,DESCRIPTION,ENVIRONMENT,BUSINESS_UNIT,ID\n" + "prod,Production,prod,web," + groupID + "\n"

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "list", args: []string{"list", "--output", "csv"}, want: row},
		{name: "get", args: []string{"get", groupID, "--output", "csv"}, want: row},
		{name: "create", args: []string{"create", "--name", "prod", "--yes"}, want: "Created cloud group: " + groupID + "\n"},
		{name: "delete", args: []string{"delete", groupID, "-y", "-o", "csv"}, want: "RESULT,ERROR,ID\ndeleted,," + groupID + "\n"},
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

func TestRequiredInputSkipsAPI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		args    []string
		wantErr string
	}{
		{[]string{"create"}, "required flag(s)"},
		{[]string{"get"}, "requires at least 1 arg(s)"},
		{[]string{"delete"}, "requires at least 1 arg(s)"},
		{[]string{"update", "--name", "x"}, "accepts 1 arg(s)"},
		{[]string{"get", "--ids", groupID}, "unknown flag: --ids"},
		{[]string{"update", "--id", groupID}, "unknown flag: --id"},
		{[]string{"get", groupID, "-"}, `"-" reads cloud group IDs from stdin`},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(NewGroupsCmd(env.Factory), tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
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
		"update": {"update", groupID, "--name", "renamed"},
		"delete": {"delete", groupID},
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

// TestGet_StdinAndMissing checks that get reads IDs from stdin with "-",
// and that an ID that matches no group fails after the groups it found.
func TestGet_StdinAndMissing(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{
		http.MethodGet + " " + entitiesPath: cmdtest.OK(map[string]any{"resources": []any{group}}),
	}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(groupID + "\n\nnope\n" + groupID + "\n"))

	out, _, err := env.Run(NewGroupsCmd(env.Factory), "get", "-", "--columns", "id", "--no-headers")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 IDs did not match any cloud group: nope") {
		t.Fatalf("error = %v, want ErrIncomplete naming nope", err)
	}
	if out != groupID+"\n" {
		t.Errorf("stdout = %q, want the group found", out)
	}
	reqs := rec.Requests(entitiesPath)
	if len(reqs) != 1 || strings.Join(reqs[0].Query["ids"], ",") != groupID+",nope" {
		t.Errorf("requests = %+v, want one with ids %s,nope", reqs, groupID)
	}
}

// TestDelete_StdinNeedsYes checks that IDs from stdin need --yes.
func TestDelete_StdinNeedsYes(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(groupID + "\n"))

	_, _, err := env.Run(NewGroupsCmd(env.Factory), "delete", "-")
	if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
		t.Fatalf("error = %v, want a refusal that names --yes", err)
	}
	if n := len(rec.Requests("")); n != 0 {
		t.Errorf("sent %d requests, want none", n)
	}
}

// TestUpdate_SendsOnlySetFlags checks that update sends the flags the user
// set, an empty value too, and no other field.
func TestUpdate_SendsOnlySetFlags(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{
		http.MethodPatch + " " + entitiesPath: cmdtest.OK(map[string]any{"resources": []string{groupID}}),
	}.Handler(t))
	env := cmdtest.NewEnv(t, rec)

	if _, _, err := env.Run(NewGroupsCmd(env.Factory), "update", groupID, "--name", "renamed", "--description", "", "--yes"); err != nil {
		t.Fatal(err)
	}
	reqs := rec.Requests(entitiesPath)
	if len(reqs) != 1 {
		t.Fatalf("sent %d requests, want 1", len(reqs))
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(reqs[0].Body), &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"id": groupID, "name": "renamed", "description": ""}
	if !maps.Equal(body, want) {
		t.Errorf("body = %v, want %v", body, want)
	}
}

// TestList_TableFlags checks that list has the table and client-side filter
// flags.
func TestList_TableFlags(t *testing.T) {
	t.Parallel()
	other := map[string]any{"id": "g2", "name": "dev", "environment": "dev"}
	env := cmdtest.NewEnv(t, cmdtest.Routes{
		http.MethodGet + " " + combinedPath: cmdtest.OK(map[string]any{"resources": []any{group, other}, "meta": map[string]any{"pagination": map[string]any{"total": 2}}}),
	}.Handler(t))

	out, _, err := env.Run(NewGroupsCmd(env.Factory), "list", "--grep", "dev", "--columns", "name,id", "--no-headers")
	if err != nil {
		t.Fatal(err)
	}
	if want := "dev  g2\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

// TestAggregate checks the bucket table, the JSON shape, and that an unknown
// --group-by field is refused before any request.
func TestAggregate(t *testing.T) {
	t.Parallel()
	dev := map[string]any{"id": "g2", "name": "dev", "environment": "dev"}
	api := cmdtest.Routes{
		http.MethodGet + " " + combinedPath: cmdtest.OK(map[string]any{"resources": []any{group, dev, group}, "meta": map[string]any{"pagination": map[string]any{"total": 3}}}),
	}
	env := cmdtest.NewEnv(t, api.Handler(t))
	out, _, err := env.Run(NewGroupsCmd(env.Factory), "aggregate", "--group-by", "Environment", "--output", "csv")
	if err != nil || out != "VALUE,COUNT\nprod,2\ndev,1\n" {
		t.Errorf("csv: stdout %q, error %v", out, err)
	}
	out, _, err = env.Run(NewGroupsCmd(env.Factory), "aggregate", "--group-by", "environment", "--output", "json")
	if err != nil || !strings.Contains(out, `"value": "prod"`) || !strings.Contains(out, `"count": 2`) {
		t.Errorf("json: stdout %q, error %v", out, err)
	}

	rec := cmdtest.NewRecorder(api.Handler(t))
	env = cmdtest.NewEnv(t, rec)
	if _, _, err := env.Run(NewGroupsCmd(env.Factory), "aggregate", "--group-by", "region"); err == nil || !strings.Contains(err.Error(), `invalid --group-by "region"`) {
		t.Errorf("--group-by region: error = %v", err)
	}
	if n := len(rec.Requests("")); n != 0 {
		t.Errorf("sent %d requests, want none", n)
	}
}
