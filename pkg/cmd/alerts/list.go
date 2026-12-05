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

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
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
			# The 100 newest alerts
			falcon alerts list

			# New critical and high endpoint detections from the last day
			falcon alerts list --product epp --status new --severity critical,high --since 24h

			# Any FQL, joined with the shortcut flags
			falcon alerts list --product idp --filter "assigned_to_name:!*"

			# Free-text search across alert metadata
			falcon alerts list --query mimikatz --since 7d

			# Every matching alert, as JSON lines
			falcon alerts list --product ngsiem --since 24h --all --output jsonl

			# Full composite IDs only, one per line, for 'falcon alerts update -'
			falcon alerts list --status new --product epp --output csv --columns id --no-headers
		`),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	addFilterFlags(cmd, f, &opts.Filters)
	cmd.Flags().StringVar(&opts.Query, "query", "", "Free-text search across alert metadata (at most 10,000 results)")
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddCursorPagingFlags(cmd, &opts.Paging, 100)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)
	cmd.MarkFlagsMutuallyExclusive("query", "after")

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

	io := opts.Factory.IOStreams
	progress := cmdutil.NewProgress(io.ErrOut, io.IsStderrTTY(), opts.Paging)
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

	switch {
	case errors.Is(err, alerts.ErrMaxResults):
		fmt.Fprintf(io.ErrOut, "warning: %v\n", err)
		if res.Next != "" {
			fmt.Fprintf(io.ErrOut, "To continue, add: --after %s\n", res.Next)
		}
	case errors.Is(err, falcon.ErrMaxOffset):
		fmt.Fprintf(io.ErrOut, "warning: --query stops at %d of about %d results; narrow the search or the filter to see the rest\n", alerts.MaxQueryWindow, res.Total)
	case err != nil:
		return err
	case !opts.Paging.All && res.Next != "" && io.IsStderrTTY():
		fmt.Fprintf(io.ErrOut, "Showing %d of about %d alerts. Use --all for every page, or --after %s for the next one.\n", len(res.Alerts), res.Total, res.Next)
	}

	shown := output.FilterAndSort(res.Alerts, alertTable, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), alertTable, opts.Table.ToOutputTableOptions())
	return printer.Print(io.Out, shown)
}
