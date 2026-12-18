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
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestToOutputTableOptionsMaxColWidth(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		args           []string
		wantWidth      int
		wantNoTruncate bool
	}{
		{name: "default", args: nil, wantWidth: 50},
		{name: "explicit width", args: []string{"--max-col-width", "20"}, wantWidth: 20},
		{name: "zero is unlimited", args: []string{"--max-col-width", "0"}, wantWidth: 0},
		{name: "no-truncate wins", args: []string{"--no-truncate", "--max-col-width", "20"}, wantWidth: 0, wantNoTruncate: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var opts TableFormattingOptions
			cmd := &cobra.Command{Use: "x"}
			AddTableFormattingFlags(cmd, &opts)
			if err := cmd.ParseFlags(tt.args); err != nil {
				t.Fatalf("ParseFlags: %v", err)
			}
			got := opts.ToOutputTableOptions()
			if got.MaxColWidth != tt.wantWidth || got.NoTruncate != tt.wantNoTruncate {
				t.Errorf("got MaxColWidth=%d NoTruncate=%v, want %d/%v",
					got.MaxColWidth, got.NoTruncate, tt.wantWidth, tt.wantNoTruncate)
			}
		})
	}
}

// listFlags is what a list command's RunE sees after the flag hooks ran.
type listFlags struct {
	filter string
	limit  int64
	offset int64
	all    bool
	max    int64
	ran    bool
}

// newListCmd builds a command with the same flag helpers as the list
// commands, plus an inner PreRunE that the helpers must chain to.
func newListCmd(f *listFlags, innerPreRunErr error) *cobra.Command {
	cmd := &cobra.Command{
		Use:  "list",
		Args: cobra.NoArgs,
		PreRunE: func(*cobra.Command, []string) error {
			return innerPreRunErr
		},
		RunE: func(*cobra.Command, []string) error {
			f.ran = true
			return nil
		},
	}
	AddFilterFlag(cmd, &f.filter)
	AddPaginationFlags(cmd, &f.limit, &f.offset, 100)
	AddAllFlag(cmd, &f.all, &f.limit)
	AddMaxResultsFlag(cmd, &f.max, &f.all)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	return cmd
}

func TestListFlagHooks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		args      []string
		wantErr   string
		wantLimit int64
	}{
		{name: "defaults", args: nil, wantLimit: 100},
		{name: "valid filter", args: []string{"--filter", "severity:'high'"}, wantLimit: 100},
		{name: "bare field is not FQL", args: []string{"--filter", "severity"}, wantErr: "invalid FQL filter"},
		{name: "all without limit uses the API maximum", args: []string{"--all"}, wantLimit: 0},
		{name: "all keeps an explicit limit as the page size", args: []string{"--all", "--limit", "25"}, wantLimit: 25},
		{name: "all and offset are exclusive", args: []string{"--all", "--offset", "10"}, wantErr: "[all offset]"},
		{name: "max-results with all", args: []string{"--all", "--max-results", "500"}, wantLimit: 0},
		{name: "max-results needs all", args: []string{"--max-results", "500"}, wantErr: "--max-results needs --all"},
		{name: "max-results must not be negative", args: []string{"--all", "--max-results", "-1"}, wantErr: "must not be negative"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var f listFlags
			cmd := newListCmd(&f, nil)
			cmd.SetArgs(tt.args)

			err := cmd.Execute()

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Execute() error = %v, want it to contain %q", err, tt.wantErr)
				}
				if f.ran {
					t.Error("RunE ran after a flag error, so the request would reach the API")
				}
				return
			}
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if f.limit != tt.wantLimit {
				t.Errorf("limit = %d, want %d", f.limit, tt.wantLimit)
			}
		})
	}
}

// TestListFlagHooks_ChainPreRunE checks that the helpers keep a command's own
// PreRunE, which commands use for their own validation.
func TestListFlagHooks_ChainPreRunE(t *testing.T) {
	t.Parallel()
	var f listFlags
	cmd := newListCmd(&f, errInner)
	cmd.SetArgs([]string{"--all"})

	if err := cmd.Execute(); !errors.Is(err, errInner) {
		t.Fatalf("Execute() error = %v, want the inner PreRunE error", err)
	}
	if f.ran {
		t.Error("RunE ran although PreRunE failed")
	}
}

var errInner = errors.New("inner pre-run failed")
