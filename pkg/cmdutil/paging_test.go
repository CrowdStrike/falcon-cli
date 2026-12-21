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
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/spf13/cobra"
)

func runPaging(t *testing.T, args ...string) (ListPaging, error) {
	t.Helper()
	var p ListPaging
	cmd := &cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { return nil }}
	AddListPagingFlags(cmd, &p, func() int64 { return 30 })
	cmd.SetArgs(args)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	return p, err
}

func TestAddListPagingFlags(t *testing.T) {
	t.Parallel()
	tests := []struct {
		args    []string
		want    ListPaging
		wantErr string
	}{
		{args: nil, want: ListPaging{Limit: 30}},
		{args: []string{"--limit", "5"}, want: ListPaging{Limit: 5}},
		{args: []string{"--limit", "50000"}, want: ListPaging{Limit: 50000}},
		{args: []string{"--all"}, want: ListPaging{All: true}},
		{args: []string{"--limit", "0"}, wantErr: "--limit must be a positive number"},
		{args: []string{"--limit", "-1"}, wantErr: "--limit must be a positive number"},
		{args: []string{"--all", "--limit", "5"}, wantErr: "--all and --limit can't be used together"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			got, err := runPaging(t, tt.args...)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("= %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

// walkStreams returns IOStreams whose stdin, stdout and stderr all count as
// terminals when tty is set, with stdin reading from stdin.
func walkStreams(stdin string, tty bool) (*iostreams.IOStreams, *bytes.Buffer) {
	var errOut bytes.Buffer
	ios := &iostreams.IOStreams{In: io.NopCloser(strings.NewReader(stdin)), Out: &bytes.Buffer{}, ErrOut: &errOut}
	ios.SetStdoutTTY(tty)
	ios.SetStdinTTY(tty)
	ios.SetStderrTTY(tty)
	return ios, &errOut
}

// TestWalk_LargeWalkWarns checks that a walk of more than LargeWalkThreshold
// results warns once on stderr and goes on: --all is consent enough for a
// read, so there is no prompt and no error.
func TestWalk_LargeWalkWarns(t *testing.T) {
	t.Parallel()
	const warning = "warning: fetching about %d alerts; press Ctrl-C to stop, or narrow the filter\n"
	tests := []struct {
		name        string
		paging      ListPaging
		total       int64
		tty         bool
		wantWarning int64 // the count in the warning; 0 means no warning
	}{
		{name: "small walk", paging: ListPaging{All: true}, total: LargeWalkThreshold},
		{name: "large total, small limit", paging: ListPaging{Limit: 100}, total: 1_000_000},
		{name: "large limit, small total", paging: ListPaging{Limit: 50000}, total: 3000},
		{name: "all, large, no terminal", paging: ListPaging{All: true}, total: 1_623_381, wantWarning: 1_623_381},
		{name: "all, large, terminal", paging: ListPaging{All: true}, total: 1_623_381, tty: true, wantWarning: 1_623_381},
		{name: "large limit", paging: ListPaging{Limit: 20000}, total: 1_623_381, wantWarning: 20000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ios, errOut := walkStreams("", tt.tty)
			w := NewWalk(ios, tt.paging, 1000, "alerts")
			for _, fetched := range []int64{1000, 2000} {
				if err := w.Page(fetched, tt.total); err != nil {
					t.Fatalf("Page(%d) error = %v, want nil: a large read is not an error", fetched, err)
				}
			}
			w.Done()
			got := strings.Count(errOut.String(), "warning:")
			switch {
			case tt.wantWarning == 0 && got != 0:
				t.Errorf("stderr = %q, want no warning", errOut.String())
			case tt.wantWarning != 0 && (got != 1 || !strings.Contains(errOut.String(), fmt.Sprintf(warning, tt.wantWarning))):
				t.Errorf("stderr = %q, want the warning once: %q", errOut.String(), fmt.Sprintf(warning, tt.wantWarning))
			}
			if strings.Contains(errOut.String(), "Continue?") {
				t.Errorf("stderr = %q, want no prompt", errOut.String())
			}
		})
	}
}

func TestWalk_PastTheAPIMaximumFailsFast(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		paging   ListPaging
		total    int64
		wantErr  bool
		wantFlag string
	}{
		{name: "all, total over the maximum", paging: ListPaging{All: true}, total: 170032, wantErr: true, wantFlag: "--all"},
		{name: "limit over the maximum", paging: ListPaging{Limit: 10001}, total: 170032, wantErr: true, wantFlag: "--limit 10001"},
		{name: "limit at the maximum", paging: ListPaging{Limit: 10000}, total: 170032},
		{name: "all, total at the maximum", paging: ListPaging{All: true}, total: 10000},
		{name: "large limit, small total", paging: ListPaging{Limit: 50000}, total: 614},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ios, _ := walkStreams("", false)
			w := NewWalk(ios, tt.paging, 1000, "alerts")
			w.MaxResults = 10000
			err := w.Page(1000, tt.total)
			if got := errors.Is(err, ErrPastMaxResults); got != tt.wantErr || (!tt.wantErr && err != nil) {
				t.Fatalf("Page() error = %v, want ErrPastMaxResults: %v", err, tt.wantErr)
			}
			if tt.wantErr && errors.Is(err, ErrIncomplete) {
				t.Errorf("error = %v is ErrIncomplete, but nothing was printed", err)
			}
			if tt.wantErr && !strings.Contains(err.Error(), "this API matches about 170032 alerts and can read only the first 10000, so "+tt.wantFlag+" can't return them.") {
				t.Errorf("error = %v, want the total, the maximum and %s", err, tt.wantFlag)
			}
		})
	}
}

func TestWalk_MaxSourceAndFixReplaceTheDefaults(t *testing.T) {
	t.Parallel()
	ios, _ := walkStreams("", false)
	w := NewWalk(ios, ListPaging{Limit: 20000}, 1000, "alerts")
	w.MaxResults = 10000
	w.MaxSource = "--query"
	w.MaxFix = "Add --since to narrow the search"
	err := w.Page(1000, 170032)
	want := "--query matches about 170032 alerts and can read only the first 10000, so --limit 20000 can't return them. " +
		"Add --since to narrow the search, or set --limit to 10000 or less"
	if err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestWalk_ProgressLine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		paging   ListPaging
		total    int64
		tty      bool
		wantLine bool
	}{
		{name: "one page, terminal", paging: ListPaging{Limit: 100}, total: 50000, tty: true},
		{name: "many pages, terminal", paging: ListPaging{All: true}, total: 5000, tty: true, wantLine: true},
		{name: "many pages, no terminal", paging: ListPaging{All: true}, total: 5000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var errOut bytes.Buffer
			ios := &iostreams.IOStreams{In: io.NopCloser(strings.NewReader("")), Out: &bytes.Buffer{}, ErrOut: &errOut}
			ios.SetStderrTTY(tt.tty)
			w := NewWalk(ios, tt.paging, 1000, "alerts")
			_ = w.Page(1000, tt.total)
			w.Done()
			if got := strings.Contains(errOut.String(), "Fetched 1000 of about"); got != tt.wantLine {
				t.Errorf("progress line = %v, want %v: %q", got, tt.wantLine, errOut.String())
			}
		})
	}
}

func TestPrintMoreHint(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	PrintMoreHint(&buf, 5, 5, "hosts")
	PrintMoreHint(&buf, 0, 0, "hosts")
	if buf.Len() != 0 {
		t.Errorf("hint = %q, want none when every match was returned", buf.String())
	}
	PrintMoreHint(&buf, 5, 1289, "hosts")
	if want := "Showing 5 of about 1289 hosts. Use --limit for more, or --all for every one.\n"; buf.String() != want {
		t.Errorf("hint = %q, want %q", buf.String(), want)
	}
}
