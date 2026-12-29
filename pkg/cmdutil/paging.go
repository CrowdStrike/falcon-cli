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

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/spf13/cobra"
)

// LargeWalkThreshold is the number of results above which a walk prints a
// warning on stderr before it goes on.
const LargeWalkThreshold = 10000

// ErrPastMaxResults reports that a walk needs more results than the API can
// page to, so it stopped after the first page. The command printed nothing.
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
}

// AddListPagingFlags adds --limit and --all. pageSize gives the number of
// results when neither is set; it is called when the command runs, after the
// config file is read.
func AddListPagingFlags(cmd *cobra.Command, p *ListPaging, pageSize func() int64) {
	cmd.Flags().Int64Var(&p.Limit, "limit", 0, "Number of results to return (default: page_size in the config, FALCON_PAGE_SIZE, or 30)")
	cmd.Flags().BoolVar(&p.All, "all", false, "Return every result (narrow with a filter first: this can be many pages)")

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

// Walk watches a list command's walk through the API pages. It warns on
// stderr when the walk will fetch more than LargeWalkThreshold results and,
// when stderr is a terminal, draws a progress line for walks of more than one
// page. Done turns a walk that the API's depth window stopped into the error
// for the user. The window itself is set once, as falcon.WalkRequest.MaxDepth
// in the API code.
type Walk struct {
	ios     *iostreams.IOStreams
	paging  ListPaging
	pageMax int64
	noun    string
	// MaxSource, when set, names what can't page past its depth window in
	// the error for a walk past it, e.g. "--query". The default is "this API".
	MaxSource string
	// MaxFix, when set, replaces the advice in that error on how to get
	// fewer results. The default is "Narrow the filter".
	MaxFix string

	checked bool
	drawn   bool
	fetched int64
	total   int64
}

// NewWalk returns a Walk for a command with the given paging flags. pageMax
// is the largest page the API returns, and noun names the results, e.g.
// "alerts".
func NewWalk(ios *iostreams.IOStreams, p ListPaging, pageMax int64, noun string) *Walk {
	return &Walk{ios: ios, paging: p, pageMax: pageMax, noun: noun}
}

// Page records that fetched of about total results have been fetched. Pass
// it as falcon.WalkRequest.OnPage. It always returns nil.
func (w *Walk) Page(fetched, total int64) error {
	w.fetched, w.total = fetched, total
	want := total
	if !w.paging.All {
		want = min(w.paging.Limit, total)
	}
	if !w.checked {
		w.checked = true
		if want > LargeWalkThreshold {
			// A read changes nothing, so --all is consent enough. The warning
			// lets a person press Ctrl-C and an agent see what it asked for.
			fmt.Fprintf(w.ios.ErrOut, "warning: fetching about %d %s; press Ctrl-C to stop, or narrow the filter\n", want, w.noun)
		}
	}
	if want > w.pageMax && w.ios.IsStderrTTY() {
		fmt.Fprintf(w.ios.ErrOut, "\rFetched %d of about %d", fetched, want)
		w.drawn = true
	}
	return nil
}

// Done ends the progress line, so the next output starts on a new line, and
// returns the error of the walk for the user:
//
//   - A *falcon.DepthError, a walk that needs more than the API's depth
//     window, becomes an error wrapping ErrPastMaxResults. Nothing was
//     fetched past the first page, so the command prints nothing.
//   - falcon.ErrMaxOffset, a walk that got to the window only later, becomes
//     an error wrapping ErrIncomplete. The command prints the results it got,
//     then returns it. With no total, the error says that more may match.
//
// Any other error is returned unchanged.
func (w *Walk) Done(err error) error {
	w.clear()
	source, fix := w.MaxSource, w.MaxFix
	if source == "" {
		source = "this API"
	}
	if fix == "" {
		fix = "Narrow the filter"
	}
	if depth, ok := errors.AsType[*falcon.DepthError](err); ok {
		msg := fmt.Sprintf("%s matches about %d %s and can read only the first %d, so %s can't return them. %s, or set --limit to %d or less",
			source, depth.Total, w.noun, depth.Depth, w.request(), fix, depth.Depth)
		return &walkError{kind: ErrPastMaxResults, msg: msg}
	}
	if errors.Is(err, falcon.ErrMaxOffset) {
		if w.total > w.fetched {
			// The total grew past the window during the walk.
			return fmt.Errorf("%w: printed the first %d of about %d %s; %s can read no more. %s",
				ErrIncomplete, w.fetched, w.total, w.noun, source, fix)
		}
		// The API reports no total, so the walk can't tell whether more match.
		return fmt.Errorf("%w: printed the first %d %s; %s can read no more, so more may match. %s",
			ErrIncomplete, w.fetched, w.noun, source, fix)
	}
	return err
}

// request names the flag that asked for the walk, as the user typed it.
func (w *Walk) request() string {
	if w.paging.All {
		return "--all"
	}
	return fmt.Sprintf("--limit %d", w.paging.Limit)
}

func (w *Walk) clear() {
	if w.drawn {
		fmt.Fprint(w.ios.ErrOut, "\r\033[K")
		w.drawn = false
	}
}

// PrintMoreHint writes to w, the command's stderr, that more results match
// than were returned, and how to get them. It prints nothing when every match was
// returned. maxDepth is the API's depth window, the WalkRequest.MaxDepth of
// the walk, or 0 for none: when more match than that, --all would fail, so
// the hint does not offer it. noun is plural, e.g. "alerts".
func PrintMoreHint(w io.Writer, got int, total, maxDepth int64, noun string) {
	if total <= int64(got) {
		return
	}
	if maxDepth > 0 && total > maxDepth {
		fmt.Fprintf(w, "Showing %d of about %d %s. Use --limit (up to %d) for more, or narrow the filter.\n", got, total, noun, maxDepth)
		return
	}
	fmt.Fprintf(w, "Showing %d of about %d %s. Use --limit for more, or --all for every one.\n", got, total, noun)
}
