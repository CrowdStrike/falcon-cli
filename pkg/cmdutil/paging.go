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
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// LargeWalkThreshold is the number of results above which a --all walk
// prints a warning before it continues.
const LargeWalkThreshold = 10000

// CursorPaging holds the paging flags of a list command whose API pages with
// a cursor (an after token). Such commands have no --offset.
type CursorPaging struct {
	Limit      int64
	All        bool
	After      string
	MaxResults int64
}

// AddCursorPagingFlags adds --limit, --all, --after and --max-results.
// pageSize gives the page size of a single-page call when --limit is not set;
// it is called when the command runs, after the config file is read. With
// --all and no explicit --limit, Limit becomes 0 so the API layer uses its
// maximum.
func AddCursorPagingFlags(cmd *cobra.Command, p *CursorPaging, pageSize func() int64) {
	cmd.Flags().Int64Var(&p.Limit, "limit", 0, "Number of results per page (default: page_size in the config, FALCON_PAGE_SIZE, or 30)")
	cmd.Flags().BoolVar(&p.All, "all", false, "Fetch every page; --limit then sets the page size (default: the API maximum)")
	cmd.Flags().StringVar(&p.After, "after", "", "Continue from the page token a previous call printed")
	cmd.Flags().Int64Var(&p.MaxResults, "max-results", 0, "With --all, stop after this many results (0 = no limit)")

	prev := cmd.PreRunE
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("limit") && p.Limit <= 0 {
			return fmt.Errorf("--limit must be a positive number")
		}
		if p.MaxResults < 0 {
			return fmt.Errorf("--max-results must not be negative")
		}
		if cmd.Flags().Changed("max-results") && !p.All {
			return fmt.Errorf("--max-results needs --all; use --limit for a single page")
		}
		if !cmd.Flags().Changed("limit") {
			p.Limit = 0
			if !p.All {
				p.Limit = pageSize()
			}
		}
		if prev != nil {
			return prev(cmd, args)
		}
		return nil
	}
}

// Progress reports the state of a long --all walk on stderr. It writes a
// warning once when the walk is larger than LargeWalkThreshold and the user
// set no --max-results, and, when stderr is a terminal, a progress line that
// it rewrites in place.
type Progress struct {
	w          io.Writer
	tty        bool
	enabled    bool
	maxResults int64
	warned     bool
	drawn      bool
}

// NewProgress returns a Progress for a walk with the given paging flags. It
// stays silent unless p.All is set.
func NewProgress(w io.Writer, stderrTTY bool, p CursorPaging) *Progress {
	return &Progress{w: w, tty: stderrTTY, enabled: p.All, maxResults: p.MaxResults}
}

// Update records that fetched of about total results have been fetched.
func (pr *Progress) Update(fetched, total int64) {
	if !pr.enabled {
		return
	}
	if !pr.warned && pr.maxResults == 0 && total > LargeWalkThreshold {
		pr.warned = true
		pr.clear()
		fmt.Fprintf(pr.w, "warning: --all will fetch about %d results; narrow the filter or set --max-results to stop sooner\n", total)
	}
	if pr.tty {
		fmt.Fprintf(pr.w, "\rFetched %d of about %d", fetched, total)
		pr.drawn = true
	}
}

// Done ends the progress line so the next output starts on a new line.
func (pr *Progress) Done() {
	pr.clear()
}

func (pr *Progress) clear() {
	if pr.drawn {
		fmt.Fprint(pr.w, "\r\033[K")
		pr.drawn = false
	}
}
