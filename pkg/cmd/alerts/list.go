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

package alerts

import (
	"errors"
	"fmt"
	"io"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type listOptions struct {
	Factory *factory.Factory

	Filters filterFlags
	Query   string
	Sort    string
	Paging  cmdutil.CursorPaging
	Output  string
	Quiet   bool
	Table   cmdutil.TableFormattingOptions
	Client  cmdutil.ClientFilterOptions
}

// NewCmdList represents the alerts list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List alerts",
		Long: templates.LongDesc(`
			List alerts that match a filter, newest first.

			The shortcut flags (--product, --status, --severity, --since) build
			FQL and are joined to --filter with AND. Alerts hidden from the
			Falcon console are left out unless you set --include-hidden.

			list pages with a cursor and has no depth limit. --query (free-text
			search) uses a different API endpoint that stops at 10,000 results.`),
		Example: templates.Examples(`
			# The newest alerts (30 by default; set page_size in the config to change it)
			falcon alerts list

			# New critical and high endpoint detections from the last day
			falcon alerts list --product epp --status new --severity critical,high --since 24h

			# Any FQL, joined with the shortcut flags
			falcon alerts list --product idp --filter "assigned_to_name:!*"

			# Free-text search across alert metadata
			falcon alerts list --query mimikatz --since 7d

			# Every matching alert, as JSON lines
			falcon alerts list --product ngsiem --since 24h --all --output jsonl

			# Composite IDs only, one per line, for 'falcon alerts get -' and 'update -'
			falcon alerts list --status new --product epp -q
		`),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	addFilterFlags(cmd, &opts.Filters)
	cmd.Flags().StringVar(&opts.Query, "query", "", "Free-text search across alert metadata (at most 10,000 results)")
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddCursorPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmd.Flags().BoolVarP(&opts.Quiet, "quiet", "q", false, "Print only composite IDs, one per line")
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)
	cmd.MarkFlagsMutuallyExclusive("query", "after")
	cmd.MarkFlagsMutuallyExclusive("quiet", "output")
	cmd.MarkFlagsMutuallyExclusive("quiet", "columns")

	return cmd
}

func runList(cmd *cobra.Command, opts *listOptions) error {
	filter, err := opts.Filters.build()
	if err != nil {
		return err
	}
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	ios := opts.Factory.IOStreams
	progress := cmdutil.NewProgress(ios.ErrOut, ios.IsStderrTTY(), opts.Paging)
	res, err := alerts.List(cmd.Context(), client, alerts.ListParams{
		Filter:        filter,
		Query:         opts.Query,
		Sort:          opts.Sort,
		Limit:         opts.Paging.Limit,
		After:         opts.Paging.After,
		All:           opts.Paging.All,
		MaxResults:    opts.Paging.MaxResults,
		IncludeHidden: opts.Filters.Hidden,
	}, func(p alerts.Page) { progress.Update(p.Fetched, p.Total) })
	progress.Done()

	if err != nil && !errors.Is(err, alerts.ErrMaxResults) && !errors.Is(err, falcon.ErrMaxOffset) {
		return err
	}

	table := alertTable(columnsFor(opts.Filters.Products))
	shown := output.FilterAndSort(res.Alerts, table, opts.Client.ToFilterOptions())
	var printErr error
	if opts.Quiet {
		printErr = printIDs(ios.Out, shown)
	} else {
		printErr = output.NewPrinter(output.Format(opts.Output), table, opts.Table.ToOutputTableOptions()).Print(ios.Out, shown)
	}
	if printErr != nil {
		return printErr
	}

	if errors.Is(err, falcon.ErrMaxOffset) {
		// --query --all asked for every match and got the first
		// MaxQueryWindow, so the command fails after printing them.
		return fmt.Errorf("%w: --query stops at %d of about %d alerts; narrow the search or the filter to see the rest",
			cmdutil.ErrIncomplete, alerts.MaxQueryWindow, res.Total)
	}
	// Hints go to stderr after the results, so they are the last thing a
	// person sees and they never mix with the data on stdout.
	printListHint(ios.ErrOut, opts, res, err)
	return nil
}

// printListHint tells the reader whether there are more results, and the
// flag that gets them.
func printListHint(w io.Writer, opts *listOptions, res *alerts.ListResult, walkErr error) {
	got := len(res.Alerts)
	switch {
	case errors.Is(walkErr, alerts.ErrMaxResults):
		fmt.Fprintf(w, "Stopped at --max-results: %d of about %d alerts.\n", got, res.Total)
		if res.Next != "" {
			fmt.Fprintf(w, "Next page: --after %s\n", res.Next)
		}
	case opts.Paging.All:
		return
	case res.Next != "":
		fmt.Fprintf(w, "Showing %d of about %d alerts. Next page: --after %s (or --all for every page)\n", got, res.Total, res.Next)
	case opts.Query != "" && res.Total > int64(got):
		fmt.Fprintf(w, "Showing %d of about %d alerts. Use --all for every page.\n", got, res.Total)
	}
}

// printIDs writes the composite ID of each alert on its own line.
func printIDs(w io.Writer, list []*models.DetectsAlert) error {
	for _, a := range list {
		if _, err := fmt.Fprintln(w, falcon.Deref(a.CompositeID)); err != nil {
			return err
		}
	}
	return nil
}
