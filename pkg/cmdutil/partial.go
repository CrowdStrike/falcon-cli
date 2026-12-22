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
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/spf13/cobra"
)

// ErrIncomplete reports that a command printed some of the results it was
// asked for but not all of them: a walk got to the API's depth window after
// the first page (see Walk.Done), or some of the IDs it was given matched
// nothing. Return
// it after printing the results that were found, so a script sees a
// non-zero exit status while stdout still holds the partial output.
var ErrIncomplete = errors.New("results are incomplete")

// Truncated classifies the error of an --all walk. It returns (nil, true)
// for no error or a stop at --max-results, (an error wrapping ErrIncomplete,
// true) for a stop at falcon.ErrMaxOffset, and (err, false) for any other
// error. When ok is true the command prints its results, then returns
// incomplete. noun names the results, e.g. "containers".
//
// Stopping at --max-results is what the user asked for, so it is not an
// error.
func Truncated(err error, noun string) (incomplete error, ok bool) {
	switch {
	case err == nil, errors.Is(err, falcon.ErrMaxResults):
		return nil, true
	case errors.Is(err, falcon.ErrMaxOffset):
		return fmt.Errorf("%w: %w and more %s match; "+
			"narrow --filter, or set --max-results to stop sooner", ErrIncomplete, err, noun), true
	default:
		return err, false
	}
}

// NotFound returns an error wrapping ErrIncomplete that names the requested
// IDs that matched nothing, or nil when missing is empty. requested is the
// number of IDs asked for and noun names what they identify, e.g. "hosts".
func NotFound(missing []string, requested int, noun string) error {
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %d of %d IDs did not match any %s: %s",
		ErrIncomplete, len(missing), requested, noun, strings.Join(missing, ", "))
}

// AddMaxResultsFlag adds --max-results to a list command that has --all. Call
// it after AddAllFlag. With --all, the walk stops after that many results;
// when that leaves results unfetched the command still succeeds, because the
// user asked it to stop.
func AddMaxResultsFlag(cmd *cobra.Command, maxResults *int64, all *bool) {
	cmd.Flags().Int64Var(maxResults, "max-results", 0, "With --all, stop after this many results (0 = no limit)")
	prev := cmd.PreRunE
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		if *maxResults < 0 {
			return fmt.Errorf("--max-results must not be negative")
		}
		if cmd.Flags().Changed("max-results") && !*all {
			return fmt.Errorf("--max-results needs --all; use --limit for a single page")
		}
		if prev != nil {
			return prev(cmd, args)
		}
		return nil
	}
}
