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
	"github.com/crowdstrike/falcon-cli/pkg/config"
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
	Paging  cmdutil.ListPaging
	Output  string
	Table   cmdutil.TableFormattingOptions
	Client  cmdutil.ClientFilterOptions
}

// NewCmdList represents the alerts list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List alerts",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Alerts: Read"},
		Long: templates.LongDesc(`
			List alerts that match a filter, newest first.

			The shortcut flags (--product, --status, --severity, --since) build
			FQL and are joined to --filter with AND. Alerts hidden from the
			Falcon console are left out unless you set --include-hidden.

			--limit is the number of alerts to return (30 by default; set
			page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself and stops as soon as it has
			enough, so there is no page token to pass between calls. When more
			alerts match and stdout is a terminal, a note on stderr says how
			many.

			A walk of more than 10,000 alerts prints a warning on stderr and
			goes on; press Ctrl-C to stop it.

			--query is free-text search: it finds the words in any field of the
			alert, such as the triage explanation, parent and grandparent
			command lines, comments and IOC descriptions, in any case. --filter
			matches only the fields you name, and its * wildcards are
			case-sensitive, so --query finds more for a tool name, hash or user
			you don't know the field of. Free-text search can read only the
			first 10,000 matches: when more match than that, --all and a --limit
			above 10,000 fail before they fetch anything. Add --since, --product
			or --filter to narrow the search.`),
		Example: templates.Examples(`
			# The newest alerts (30 by default; set page_size in the config to change it)
			falcon alerts list

			# New critical and high endpoint detections from the last day
			falcon alerts list --product epp --status new --severity critical,high --since 24h

			# Any FQL, joined with the shortcut flags
			falcon alerts list --product idp --filter "assigned_to_name:!*"

			# Free-text search in every field of the alert, any case
			falcon alerts list --query mimikatz --since 7d

			# Every endpoint alert from the last day that mentions powershell
			falcon alerts list --query powershell --product epp --since 24h --all

			# The newest 500 alerts, as JSON lines
			falcon alerts list --product ngsiem --since 24h --limit 500 --output jsonl

			# Every matching alert
			falcon alerts list --status new --since 24h --all --output jsonl
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	addFilterFlags(cmd, &opts.Filters)
	cmd.Flags().StringVar(&opts.Query, "query", "", "Free-text search in every field of the alert, any case (reads at most the first 10,000 matches)")
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)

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
	walk := cmdutil.NewWalk(ios, opts.Paging, alerts.MaxPageSize, "alerts")
	if opts.Query != "" {
		// --query can't page past the window: a walk that needs more fails
		// after the first page instead of fetching 10,000 alerts first.
		walk.MaxResults = alerts.MaxQueryWindow
		walk.MaxSource = "--query"
		walk.MaxFix = "Add --since, --product or --filter to narrow the search"
	}
	res, err := alerts.List(cmd.Context(), client, alerts.ListParams{
		Filter:        filter,
		Query:         opts.Query,
		Sort:          opts.Sort,
		Limit:         opts.Paging.Limit,
		All:           opts.Paging.All,
		IncludeHidden: opts.Filters.Hidden,
	}, walk.Page)
	walk.Done()

	if err != nil && !errors.Is(err, falcon.ErrMaxOffset) {
		return err
	}
	// The walk checks the window after the first page, so ErrMaxOffset is
	// left only when the total grew past it during the walk.

	table := alertTable(columnsFor(opts.Filters.Products))
	shown := output.FilterAndSort(res.Alerts, table, opts.Client.ToFilterOptions())
	if err := output.NewPrinter(output.Format(opts.Output), table, opts.Table.ToOutputTableOptions()).Print(ios.Out, shown); err != nil {
		return err
	}

	if err != nil {
		// The matches grew past the window during the walk, so only the
		// first MaxQueryWindow were printed: the command fails after them.
		return fmt.Errorf("%w: printed the first %d of about %d alerts; --query can read no more. Add --since, --product or --filter to narrow the search",
			cmdutil.ErrIncomplete, alerts.MaxQueryWindow, res.Total)
	}
	// The hint goes to stderr after the results, so it is the last thing a
	// person sees and never mixes with the data on stdout. It is for a person
	// at a terminal, so a pipe or a file gets none.
	if ios.IsStdoutTTY() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(res.Alerts), res.Total, "alerts")
	}
	return nil
}
