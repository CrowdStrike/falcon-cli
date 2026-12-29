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

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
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
// terminals when tty is set, with an empty stdin.
func walkStreams(tty bool) (*iostreams.IOStreams, *bytes.Buffer) {
	var errOut bytes.Buffer
	ios := &iostreams.IOStreams{In: io.NopCloser(strings.NewReader("")), Out: &bytes.Buffer{}, ErrOut: &errOut}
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
			ios, errOut := walkStreams(tt.tty)
			w := NewWalk(ios, tt.paging, 1000, "alerts")
			for _, fetched := range []int64{1000, 2000} {
				if err := w.Page(fetched, tt.total); err != nil {
					t.Fatalf("Page(%d) error = %v, want nil: a large read is not an error", fetched, err)
				}
			}
			_ = w.Done(nil)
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

// TestWalk_DoneTurnsADepthErrorIntoTheUserError checks the message for a
// walk that needs more than the API's depth window. It is not ErrIncomplete:
// nothing was printed.
func TestWalk_DoneTurnsADepthErrorIntoTheUserError(t *testing.T) {
	t.Parallel()
	depth := fmt.Errorf("wrapped: %w", &falcon.DepthError{Depth: 10000, Total: 170032})
	tests := []struct {
		name   string
		paging ListPaging
		source string
		fix    string
		want   string
	}{
		{
			name: "all, defaults", paging: ListPaging{All: true},
			want: "this API matches about 170032 alerts and can read only the first 10000, so --all can't return them. Narrow the filter, or set --limit to 10000 or less",
		},
		{
			name: "limit, source and fix", paging: ListPaging{Limit: 20000}, source: "--query", fix: "Add --since to narrow the search",
			want: "--query matches about 170032 alerts and can read only the first 10000, so --limit 20000 can't return them. Add --since to narrow the search, or set --limit to 10000 or less",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ios, errOut := walkStreams(false)
			w := NewWalk(ios, tt.paging, 1000, "alerts")
			w.MaxSource, w.MaxFix = tt.source, tt.fix
			err := w.Done(depth)
			if !errors.Is(err, ErrPastMaxResults) || errors.Is(err, ErrIncomplete) || err.Error() != tt.want {
				t.Fatalf("Done() = %v, want ErrPastMaxResults, not ErrIncomplete: %q", err, tt.want)
			}
			if errOut.Len() != 0 {
				t.Errorf("stderr = %q, want empty", errOut.String())
			}
		})
	}
}

// TestWalk_DoneReportsALaterStopAsIncomplete checks a walk that got to the
// depth window only after the first page: what it printed is incomplete.
// With a total that grew past the window it says how many match; with no
// total it says that more may match.
func TestWalk_DoneReportsALaterStopAsIncomplete(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		total int64
		want  string
	}{
		{name: "total grew", total: 10500, want: "printed the first 10000 of about 10500 detections; this API can read no more. Narrow the filter"},
		{name: "no total", total: 0, want: "printed the first 10000 detections; this API can read no more, so more may match. Narrow the filter"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ios, _ := walkStreams(false)
			w := NewWalk(ios, ListPaging{All: true}, 100, "detections")
			_ = w.Page(9900, tt.total)
			_ = w.Page(10000, tt.total)
			err := w.Done(fmt.Errorf("%w (10000)", falcon.ErrMaxOffset))
			if !errors.Is(err, ErrIncomplete) || !strings.HasSuffix(err.Error(), tt.want) {
				t.Fatalf("Done() = %v, want ErrIncomplete ending with %q", err, tt.want)
			}
		})
	}
}

func TestWalk_DoneReturnsOtherErrorsUnchanged(t *testing.T) {
	t.Parallel()
	ios, _ := walkStreams(false)
	w := NewWalk(ios, ListPaging{Limit: 5}, 100, "hosts")
	boom := errors.New("boom")
	if err := w.Done(boom); err != boom { //nolint:errorlint // must be unchanged
		t.Errorf("Done(boom) = %v, want boom unchanged", err)
	}
	if err := w.Done(nil); err != nil {
		t.Errorf("Done(nil) = %v, want nil", err)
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
			_ = w.Done(nil)
			if got := strings.Contains(errOut.String(), "Fetched 1000 of about"); got != tt.wantLine {
				t.Errorf("progress line = %v, want %v: %q", got, tt.wantLine, errOut.String())
			}
		})
	}
}

func TestPrintMoreHint(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	PrintMoreHint(&buf, 5, 5, 0, "hosts")
	PrintMoreHint(&buf, 0, 0, 0, "hosts")
	PrintMoreHint(&buf, 30, 30, 10000, "images")
	if buf.Len() != 0 {
		t.Errorf("hint = %q, want none when every match was returned", buf.String())
	}
	tests := []struct {
		total, maxDepth int64
		want            string
	}{
		{total: 1289, want: "Showing 5 of about 1289 hosts. Use --limit for more, or --all for every one.\n"},
		{total: 10000, maxDepth: 10000, want: "Showing 5 of about 10000 hosts. Use --limit for more, or --all for every one.\n"},
		{total: 11158, maxDepth: 10000, want: "Showing 5 of about 11158 hosts. Use --limit (up to 10000) for more, or narrow the filter.\n"},
	}
	for _, tt := range tests {
		buf.Reset()
		PrintMoreHint(&buf, 5, tt.total, tt.maxDepth, "hosts")
		if buf.String() != tt.want {
			t.Errorf("total %d, depth %d: hint = %q, want %q", tt.total, tt.maxDepth, buf.String(), tt.want)
		}
	}
}
