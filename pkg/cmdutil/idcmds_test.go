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

package cmdutil_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

type widget struct{ ID, Name string }

var widgetTable = &output.TableDefinition{
	Headers: []string{"NAME", "ID"},
	RowFunc: func(item any) []string {
		w, ok := item.(widget)
		if !ok {
			return []string{"", ""}
		}
		return []string{w.Name, w.ID}
	},
}

// fakeAPI records the IDs each call got and returns the widgets it knows.
type fakeAPI struct{ got [][]string }

func (a *fakeAPI) get(_ context.Context, _ *client.CrowdStrikeAPISpecification, ids []string) ([]widget, error) {
	a.got = append(a.got, ids)
	var out []widget
	for _, id := range ids {
		if id != "nope" {
			out = append(out, widget{ID: id, Name: "w-" + id})
		}
	}
	return out, nil
}

func (a *fakeAPI) delete(_ context.Context, _ *client.CrowdStrikeAPISpecification, ids []string) error {
	a.got = append(a.got, ids)
	return nil
}

func TestNewGetCmd(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		args    []string
		stdin   string
		wantOut string
		wantErr string
		wantIDs []string
	}{
		{name: "arguments", args: []string{"a", "b", "a"}, wantOut: "a\nb\n", wantIDs: []string{"a", "b"}},
		{name: "stdin", args: []string{"-"}, stdin: "a\n\nb\n", wantOut: "a\nb\n", wantIDs: []string{"a", "b"}},
		{name: "missing ID", args: []string{"a", "nope"}, wantOut: "a\n", wantErr: "1 of 2 IDs did not match any widget: nope", wantIDs: []string{"a", "nope"}},
		{name: "no IDs", args: nil, wantErr: "requires at least 1 arg(s)"},
		{name: "dash and an ID", args: []string{"a", "-"}, wantErr: `"-" reads widget IDs from stdin`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &fakeAPI{}
			env := cmdtest.NewEnv(t, cmdtest.Routes{}.Handler(t))
			env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(tt.stdin))
			cmd := cmdutil.NewGetCmd(env.Factory, cmdutil.GetCmd[widget]{
				Arg: "id", Noun: "widget", Short: "Get widgets by ID", Long: "Get widgets.",
				Table: widgetTable, Get: api.get, ID: func(w widget) string { return w.ID },
			})
			out, _, err := env.Run(cmd, append(tt.args, "--columns", "id", "--no-headers")...)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if out != tt.wantOut {
				t.Errorf("stdout = %q, want %q", out, tt.wantOut)
			}
			if tt.wantIDs == nil && len(api.got) > 0 || tt.wantIDs != nil && (len(api.got) != 1 || !slices.Equal(api.got[0], tt.wantIDs)) {
				t.Errorf("API calls = %q, want one with %q", api.got, tt.wantIDs)
			}
		})
	}

	api := &fakeAPI{}
	env := cmdtest.NewEnv(t, cmdtest.Routes{}.Handler(t))
	cmd := cmdutil.NewGetCmd(env.Factory, cmdutil.GetCmd[widget]{Arg: "id", Noun: "widget", Table: widgetTable, Get: api.get, ID: func(w widget) string { return w.ID }})
	if _, _, err := env.Run(cmd, "nope"); !errors.Is(err, cmdutil.ErrIncomplete) {
		t.Errorf("error = %v, want ErrIncomplete", err)
	}
	if cmd.Use != "get <id>... | -" {
		t.Errorf("Use = %q", cmd.Use)
	}
}

func TestNewDeleteCmd(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		args    []string
		stdin   string
		wantOut string
		wantErr string
		called  bool
	}{
		{name: "with --yes", args: []string{"a", "b", "--yes", "-o", "csv"}, wantOut: "RESULT,ERROR,ID\ndeleted,,a\ndeleted,,b\n", called: true},
		{name: "one, with --yes", args: []string{"a", "--yes"}, wantOut: "RESULT   ERROR  ID\ndeleted         a\n", called: true},
		{name: "dry run", args: []string{"a", "--dry-run"}, wantOut: "Would delete 1 widget:\n  ids: a\n"},
		{name: "no --yes in a script", args: []string{"a"}, wantErr: "re-run with --yes"},
		{name: "stdin needs --yes", args: []string{"-"}, stdin: "a\n", wantErr: "re-run with --yes"},
		{name: "stdin with --yes", args: []string{"-", "--yes", "-o", "csv"}, stdin: "a\nb\n", wantOut: "RESULT,ERROR,ID\ndeleted,,a\ndeleted,,b\n", called: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &fakeAPI{}
			env := cmdtest.NewEnv(t, cmdtest.Routes{}.Handler(t))
			env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(tt.stdin))
			cmd := cmdutil.NewDeleteCmd(env.Factory, cmdutil.DeleteCmd{Arg: "id", Noun: "widget", Delete: api.delete})
			out, _, err := env.Run(cmd, tt.args...)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if out != tt.wantOut {
				t.Errorf("stdout = %q, want %q", out, tt.wantOut)
			}
			if called := len(api.got) > 0; called != tt.called {
				t.Errorf("Delete called = %v, want %v", called, tt.called)
			}
		})
	}
}

// TestNewDeleteCmd_Batches checks that delete sends the IDs in batches of
// BatchSize, goes on after a batch fails, prints a row for every ID, and
// exits 1 when any failed.
func TestNewDeleteCmd_Batches(t *testing.T) {
	t.Parallel()
	var got [][]string
	del := func(_ context.Context, _ *client.CrowdStrikeAPISpecification, ids []string) error {
		got = append(got, ids)
		if slices.Contains(ids, "c") {
			return errors.New("boom")
		}
		return nil
	}
	env := cmdtest.NewEnv(t, cmdtest.Routes{}.Handler(t))
	cmd := cmdutil.NewDeleteCmd(env.Factory, cmdutil.DeleteCmd{Arg: "uuid", Noun: "widget", BatchSize: 2, Delete: del})
	out, _, err := env.Run(cmd, "a", "b", "c", "d", "e", "--yes", "-o", "csv")

	if want := [][]string{{"a", "b"}, {"c", "d"}, {"e"}}; !slices.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("batches = %q, want %q", got, want)
	}
	if want := "RESULT,ERROR,UUID\ndeleted,,a\ndeleted,,b\nfailed,boom,c\nfailed,boom,d\ndeleted,,e\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if err == nil || err.Error() != "2 of 5 widgets not deleted (see the ERROR column)" {
		t.Errorf("error = %v, want 2 of 5 not deleted", err)
	}
	if !strings.Contains(cmd.Long, "batches of 2") {
		t.Errorf("Long = %q, want the batch size", cmd.Long)
	}
}

// TestNewDeleteCmd_DefaultBatch checks that a delete with no BatchSize sends
// falcon.MaxIDsPerRequest IDs a call.
func TestNewDeleteCmd_DefaultBatch(t *testing.T) {
	t.Parallel()
	var sizes []int
	del := func(_ context.Context, _ *client.CrowdStrikeAPISpecification, ids []string) error {
		sizes = append(sizes, len(ids))
		return nil
	}
	ids := make([]string, falcon.MaxIDsPerRequest+1)
	for i := range ids {
		ids[i] = fmt.Sprint("id", i)
	}
	env := cmdtest.NewEnv(t, cmdtest.Routes{}.Handler(t))
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(strings.Join(ids, "\n")))
	if _, _, err := env.Run(cmdutil.NewDeleteCmd(env.Factory, cmdutil.DeleteCmd{Arg: "id", Noun: "widget", Delete: del}), "-", "--yes"); err != nil {
		t.Fatal(err)
	}
	if want := []int{falcon.MaxIDsPerRequest, 1}; !slices.Equal(sizes, want) {
		t.Errorf("batch sizes = %v, want %v", sizes, want)
	}
}
