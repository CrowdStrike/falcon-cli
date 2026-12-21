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

package cmdutil

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/spf13/cobra"
)

var testPlan = Plan{Action: "delete 2 widgets", Fields: []PlanField{{"ids", "a, b"}}}

// streams returns IOStreams with the given stdin. canPrompt false makes it
// behave as in a script; true fakes a terminal.
func streams(stdin string, canPrompt bool) (*iostreams.IOStreams, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	ios := &iostreams.IOStreams{In: io.NopCloser(strings.NewReader(stdin)), Out: &out, ErrOut: &errOut}
	ios.SetForcePrompt(canPrompt)
	return ios, &out, &errOut
}

func TestBegin(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		opts        WriteOptions
		canPrompt   bool
		stdin       string
		wantProceed bool
		wantErr     error
		wantErrText string
		wantOut     string
		wantErrOut  string
	}{
		{
			name:    "dry run prints the plan to stdout and stops",
			opts:    WriteOptions{DryRun: true},
			wantOut: "Would delete 2 widgets:\n  ids: a, b\n",
		},
		{name: "yes proceeds without asking", opts: WriteOptions{Yes: true}, wantProceed: true},
		{
			name:        "a script without yes is refused",
			wantErrText: "refusing to delete 2 widgets without confirmation",
		},
		{
			name:        "yes at the prompt proceeds",
			canPrompt:   true,
			stdin:       "y\n",
			wantProceed: true,
			wantErrOut:  "This will delete 2 widgets:\n  ids: a, b\nDelete 2 widgets? [y/N]: ",
		},
		{name: "no at the prompt aborts", canPrompt: true, stdin: "n\n", wantErr: ErrAborted},
		{name: "no answer aborts", canPrompt: true, wantErr: ErrAborted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ios, out, errOut := streams(tt.stdin, tt.canPrompt)
			proceed, err := tt.opts.Begin(ios, testPlan)
			switch {
			case tt.wantErr != nil && !errors.Is(err, tt.wantErr):
				t.Fatalf("Begin() error = %v, want %v", err, tt.wantErr)
			case tt.wantErrText != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErrText) || !strings.Contains(err.Error(), "--yes")):
				t.Fatalf("Begin() error = %v, want %q and a mention of --yes", err, tt.wantErrText)
			case tt.wantErr == nil && tt.wantErrText == "" && err != nil:
				t.Fatalf("Begin() error = %v", err)
			}
			if proceed != tt.wantProceed {
				t.Errorf("Begin() proceed = %v, want %v", proceed, tt.wantProceed)
			}
			if out.String() != tt.wantOut {
				t.Errorf("stdout = %q, want %q", out.String(), tt.wantOut)
			}
			if tt.wantErrOut != "" && errOut.String() != tt.wantErrOut {
				t.Errorf("stderr = %q, want %q", errOut.String(), tt.wantErrOut)
			}
		})
	}
}

// TestAbortedIsCancel checks that no at the prompt is a cancellation, which
// the CLI turns into its cancel exit code.
func TestAbortedIsCancel(t *testing.T) {
	t.Parallel()
	if !errors.Is(ErrAborted, ErrCancel) {
		t.Errorf("ErrAborted = %v, want it to match ErrCancel", ErrAborted)
	}
}

func TestFlagFields(t *testing.T) {
	t.Parallel()
	var w WriteOptions
	var name, region, out string
	var tags []string
	cmd := &cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { return nil }}
	// Defined out of alphabetical order: the plan keeps definition order.
	cmd.Flags().StringVar(&region, "region", "*", "")
	cmd.Flags().StringVar(&name, "name", "", "")
	cmd.Flags().StringSliceVar(&tags, "tag", nil, "")
	cmd.PersistentFlags().String("profile", "dev", "")
	AddOutputFlag(cmd, &out)
	AddWriteFlags(cmd, &w)
	cmd.SetArgs([]string{"--name", "n", "--tag", "a,b", "--yes", "--output", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	got := FlagFields(cmd, false)
	want := []PlanField{{"region", "*"}, {"name", "n"}, {"tag", "a, b"}}
	if len(got) != len(want) {
		t.Fatalf("FlagFields(all) = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("FlagFields(all)[%d] = %v, want %v", i, got[i], want[i])
		}
	}
	if got := FlagFields(cmd, true); len(got) != 2 || got[0].Name != "name" || got[1].Name != "tag" {
		t.Errorf("FlagFields(setOnly) = %v, want name and tag only", got)
	}
}

func TestAddWriteFlags(t *testing.T) {
	t.Parallel()
	var w WriteOptions
	cmd := &cobra.Command{Use: "delete"}
	AddWriteFlags(cmd, &w)
	if cmd.Annotations[AnnotationWrite] != "true" {
		t.Error("command is not marked as a write command")
	}
	if f := cmd.Flags().ShorthandLookup("y"); f == nil || f.Name != "yes" {
		t.Error("-y is not the short form of --yes")
	}
	if cmd.Flags().Lookup("dry-run") == nil {
		t.Error("no --dry-run flag")
	}
}

func TestCount(t *testing.T) {
	t.Parallel()
	if got := Count(1, "group", "groups"); got != "1 group" {
		t.Errorf("Count(1) = %q", got)
	}
	if got := Count(3, "group", "groups"); got != "3 groups" {
		t.Errorf("Count(3) = %q", got)
	}
}
