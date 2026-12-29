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

package cloudcompliance

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/compliance"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
)

// posturesOptions are the flags of frameworks and rules.
type posturesOptions struct {
	Filter string
	IDs    []string
	Paging cmdutil.ListPaging
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// posturesList is what frameworks and rules differ in.
type posturesList[T any] struct {
	// noun names the results, as in "frameworks".
	noun string
	// pageMax is the largest page of IDs, for the progress line.
	pageMax int64
	table   *output.TableDefinition
	list    func(ctx context.Context, f *factory.Factory, p compliance.PosturesParams, onPage func(fetched, total int64) error) ([]T, int64, error)
}

// addPosturesFlags adds the flags of frameworks and rules to cmd. --ids
// fetches the given IDs, so it can't be used with --filter, --limit or
// --all, which select the IDs.
func addPosturesFlags(cmd *cobra.Command, opts *posturesOptions, table *output.TableDefinition) {
	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddIDsFlag(cmd, &opts.IDs, false)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, table)

	paging := cmd.PreRunE
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("ids") {
			// An empty --ids, as from an empty $IDS in a script, must not
			// fall back to the query and print unrelated results.
			opts.IDs = slices.DeleteFunc(opts.IDs, func(id string) bool { return strings.TrimSpace(id) == "" })
			if len(opts.IDs) == 0 {
				return cmdutil.FlagErrorf("--ids needs at least one ID")
			}
			for _, name := range []string{"filter", "limit", "all"} {
				if cmd.Flags().Changed(name) {
					return cmdutil.FlagErrorf("--ids and --%s can't be used together: --ids returns those IDs", name)
				}
			}
		}
		return paging(cmd, args)
	}
}

func runPostures[T any](ctx context.Context, f *factory.Factory, opts *posturesOptions, l posturesList[T]) error {
	ios := f.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, l.pageMax, l.noun)
	resources, total, err := l.list(ctx, f, compliance.PosturesParams{
		Filter: opts.Filter,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
		IDs:    opts.IDs,
	}, walk.Page)
	err = walk.Done(err)
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	shown := output.FilterAndSort(resources, l.table, opts.Client.ToFilterOptions())
	if err := output.NewPrinter(output.Format(opts.Output), l.table, opts.Table.ToOutputTableOptions()).Print(ios.Out, shown); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none. With --ids, total is 0 and there is none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(resources), total, 0, l.noun)
	}
	return nil
}
