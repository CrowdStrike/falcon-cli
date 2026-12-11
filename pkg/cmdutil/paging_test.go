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
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func runPaging(t *testing.T, args ...string) (CursorPaging, error) {
	t.Helper()
	var p CursorPaging
	cmd := &cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { return nil }}
	AddCursorPagingFlags(cmd, &p, func() int64 { return 30 })
	cmd.SetArgs(args)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	return p, err
}

func TestAddCursorPagingFlags(t *testing.T) {
	t.Parallel()
	p, err := runPaging(t)
	if err != nil || p.Limit != 30 || p.All {
		t.Errorf("defaults = %+v, %v; want limit 30 from the page size func", p, err)
	}
	p, err = runPaging(t, "--all")
	if err != nil || p.Limit != 0 {
		t.Errorf("--all = %+v, %v; want limit 0 (API maximum)", p, err)
	}
	p, err = runPaging(t, "--all", "--limit", "250", "--max-results", "1000")
	if err != nil || p.Limit != 250 || p.MaxResults != 1000 {
		t.Errorf("--all --limit 250 --max-results 1000 = %+v, %v", p, err)
	}
	if _, err := runPaging(t, "--max-results", "5"); err == nil {
		t.Error("--max-results without --all: error = nil, want an error")
	}
	p, err = runPaging(t, "--limit", "5")
	if err != nil || p.Limit != 5 {
		t.Errorf("--limit 5 = %+v, %v; want 5", p, err)
	}
	if _, err := runPaging(t, "--limit", "-1"); err == nil {
		t.Error("--limit -1: error = nil, want an error")
	}
}

func TestProgress(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	pr := NewProgress(&buf, false, CursorPaging{All: true})
	pr.Update(1000, LargeWalkThreshold+1)
	pr.Update(2000, LargeWalkThreshold+1)
	pr.Done()
	if got := strings.Count(buf.String(), "warning:"); got != 1 {
		t.Errorf("warnings = %d, want 1:\n%s", got, buf.String())
	}
	if strings.Contains(buf.String(), "Fetched") {
		t.Errorf("progress line written to a non-terminal:\n%s", buf.String())
	}

	buf.Reset()
	NewProgress(&buf, false, CursorPaging{All: true, MaxResults: 50}).Update(10, LargeWalkThreshold+1)
	NewProgress(&buf, true, CursorPaging{}).Update(10, LargeWalkThreshold+1)
	if buf.Len() != 0 {
		t.Errorf("want no output with --max-results or without --all, got %q", buf.String())
	}
}
