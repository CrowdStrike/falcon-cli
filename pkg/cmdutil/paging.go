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
	"fmt"
	"io"

	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/spf13/cobra"
)

// LargeWalkThreshold is the number of results above which a walk needs
// confirmation: --yes, or a "y" at a terminal prompt.
const LargeWalkThreshold = 10000

// ErrLargeWalk reports that a walk would fetch more than LargeWalkThreshold
// results and nobody confirmed it. The command printed nothing.
var ErrLargeWalk = errors.New("walk needs confirmation")

// ErrPastMaxResults reports that a walk needs more results than the API can
// return, so it stopped after the first page. The command printed nothing.
var ErrPastMaxResults = errors.New("walk needs more results than the API returns")

// walkError is an error from Walk. Its message is only the sentence for the
// user, and errors.Is matches its kind.
type walkError struct {
	kind error
	msg  string
}

func (e *walkError) Error() string        { return e.msg }
func (e *walkError) Is(target error) bool { return target == e.kind }

// ListPaging holds the paging flags of a list command that pages for the
// user: --limit is the number of results to return and --all returns every
// result. The command fetches as many API pages as that takes, so there is no
// page size, offset or page token to pass between calls.
type ListPaging struct {
	// Limit is the number of results to return. It is 0 with All.
	Limit int64
	// All returns every result.
	All bool
	// Yes fetches more than LargeWalkThreshold results without asking.
	Yes bool
}

// AddListPagingFlags adds --limit, --all and --yes. pageSize gives the number
// of results when neither --limit nor --all is set; it is called when the
// command runs, after the config file is read.
func AddListPagingFlags(cmd *cobra.Command, p *ListPaging, pageSize func() int64) {
	cmd.Flags().Int64Var(&p.Limit, "limit", 0, "Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30)")
	cmd.Flags().BoolVar(&p.All, "all", false, "Return every result")
	cmd.Flags().BoolVarP(&p.Yes, "yes", "y", false, fmt.Sprintf("Fetch more than %d results without asking", LargeWalkThreshold))

	prev := cmd.PreRunE
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		switch {
		case p.All && cmd.Flags().Changed("limit"):
			return FlagErrorf("--all and --limit can't be used together: --all returns every result")
		case cmd.Flags().Changed("limit") && p.Limit <= 0:
			return FlagErrorf("--limit must be a positive number")
		case p.All:
			p.Limit = 0
		case !cmd.Flags().Changed("limit"):
			p.Limit = pageSize()
		}
		if prev != nil {
			return prev(cmd, args)
		}
		return nil
	}
}

// Walk watches a list command's walk through the API pages. After the first
// page, when the walk would fetch more than LargeWalkThreshold results, it
// asks a person at a terminal to confirm, or, with no terminal and no --yes,
// stops the walk with ErrLargeWalk before it fetches more. When stderr is a
// terminal it also draws a progress line for walks of more than one page.
type Walk struct {
	ios     *iostreams.IOStreams
	paging  ListPaging
	pageMax int64
	noun    string
	// MaxResults, when positive, is the most results the API can return for
	// this walk, such as an offset window. A walk that needs more stops after
	// the first page with ErrIncomplete, because it can't get them all.
	MaxResults int64
	// MaxSource, when set, names what can't return more than MaxResults in
	// the error for a walk past it, e.g. "--query". The default is "this API".
	MaxSource string
	// MaxFix, when set, replaces the advice in that error on how to get
	// fewer results.
	MaxFix string

	checked bool
	drawn   bool
}

// NewWalk returns a Walk for a command with the given paging flags. pageMax
// is the largest page the API returns, and noun names the results, e.g.
// "alerts".
func NewWalk(ios *iostreams.IOStreams, p ListPaging, pageMax int64, noun string) *Walk {
	return &Walk{ios: ios, paging: p, pageMax: pageMax, noun: noun}
}

// Page records that fetched of about total results have been fetched. A
// non-nil error stops the walk; the API layer returns it unchanged.
func (w *Walk) Page(fetched, total int64) error {
	want := total
	if !w.paging.All {
		want = min(w.paging.Limit, total)
	}
	if !w.checked && w.MaxResults > 0 && want > w.MaxResults {
		// Fail fast: fetching the first MaxResults would take time and still
		// not be what was asked for.
		source, fix := w.MaxSource, w.MaxFix
		if source == "" {
			source = "this API"
		}
		if fix == "" {
			fix = "Narrow the filter"
		}
		msg := fmt.Sprintf("%s matches about %d %s and can read only the first %d, so %s can't return them. %s, or set --limit to %d or less",
			source, total, w.noun, w.MaxResults, w.request(), fix, w.MaxResults)
		return &walkError{kind: ErrPastMaxResults, msg: msg}
	}
	if !w.checked {
		w.checked = true
		if want > LargeWalkThreshold && !w.paging.Yes {
			if err := w.confirm(want); err != nil {
				return err
			}
		}
	}
	if want > w.pageMax && w.ios.IsStderrTTY() {
		fmt.Fprintf(w.ios.ErrOut, "\rFetched %d of about %d", fetched, want)
		w.drawn = true
	}
	return nil
}

func (w *Walk) confirm(want int64) error {
	// The prompt goes to stderr and the answer comes from stdin, so stdout
	// can be a pipe: "falcon alerts list --all | jq" still asks.
	if w.ios.GetNeverPrompt() || !w.ios.IsStdinTTY() || !w.ios.IsStderrTTY() {
		return &walkError{kind: ErrLargeWalk, msg: fmt.Sprintf("%s would fetch about %d %s. Narrow the filter, set a lower --limit, or add --yes to fetch them all", w.request(), want, w.noun)}
	}
	w.clear()
	ok, err := Confirm(w.ios.In, w.ios.ErrOut, fmt.Sprintf("This will fetch about %d %s. Continue? [y/N]: ", want, w.noun))
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	return CancelErrorf("Cancelled. Narrow the filter, set a lower --limit, or add --yes to skip this question")
}

// request names the flag that asked for the walk, as the user typed it.
func (w *Walk) request() string {
	if w.paging.All {
		return "--all"
	}
	return fmt.Sprintf("--limit %d", w.paging.Limit)
}

// Done ends the progress line so the next output starts on a new line.
func (w *Walk) Done() {
	w.clear()
}

func (w *Walk) clear() {
	if w.drawn {
		fmt.Fprint(w.ios.ErrOut, "\r\033[K")
		w.drawn = false
	}
}

// PrintMoreHint tells a person at a terminal that more results match than
// were returned, and how to get them. It prints nothing when every match was
// returned. noun is plural, e.g. "alerts".
func PrintMoreHint(w io.Writer, got int, total int64, noun string) {
	if total <= int64(got) {
		return
	}
	fmt.Fprintf(w, "Showing %d of about %d %s. Use --limit for more, or --all for every one.\n", got, total, noun)
}
