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

package hosts

import (
	"context"
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

const defaultListLimit = int64(100)

type listOptions struct {
	Factory *factory.Factory

	Filter string
	Limit  int64
	Offset string
	Sort   string
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdList represents the hosts list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List hosts",
		Long: templates.LongDesc(`
            List hosts (devices) running the Falcon sensor.

            Results are paged with an opaque token rather than a numeric offset.
            When more results are available, the token for the next page is
            printed to stderr; pass it back with --offset to continue. Keep
            --filter and --sort the same between pages.`),
		Example: templates.Examples(`
            # List hosts
            falcon hosts list

            # Filter by platform and sort by most recently seen
            falcon hosts list --filter "platform_name:'Linux'" --sort "last_seen.desc"

            # Fetch the next page using the token printed by the previous call
            falcon hosts list --offset <next-token>

            # Emit full device records as JSON
            falcon hosts list --limit 10 --output json
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd.Context(), opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmd.Flags().Int64Var(&opts.Limit, "limit", defaultListLimit,
		fmt.Sprintf("Maximum number of hosts to return (1-%d)", hosts.MaxListLimit))
	cmd.Flags().StringVar(&opts.Offset, "offset", "",
		"Pagination token from a previous call (printed to stderr as the next page token)")
	cmd.Flags().StringVar(&opts.Sort, "sort", "", "Sort expression (e.g. \"hostname.asc\" or \"last_seen.desc\")")
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)

	return cmd
}

func runList(ctx context.Context, opts *listOptions) error {
	if opts.Limit < 1 || opts.Limit > hosts.MaxListLimit {
		return cmdutil.FlagErrorf("--limit %d is out of range: must be between 1 and %d", opts.Limit, hosts.MaxListLimit)
	}

	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	res, err := hosts.List(ctx, client, hosts.ListParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Limit,
		Offset: opts.Offset,
	})
	if err != nil {
		return err
	}

	devices := output.FilterAndSort(res.Devices, hostTableDef, opts.Client.ToFilterOptions())

	printer := output.NewPrinter(output.Format(opts.Output), hostTableDef, opts.Table.ToOutputTableOptions())
	if err := printer.Print(opts.Factory.IOStreams.Out, devices); err != nil {
		return err
	}

	if res.Next != "" {
		fmt.Fprintf(opts.Factory.IOStreams.ErrOut,
			"\nFetched %d of %d matching hosts. Next page token (expires after 2 minutes):\n  --offset %s\n",
			len(res.Devices), res.Total, res.Next)
	}
	return nil
}
