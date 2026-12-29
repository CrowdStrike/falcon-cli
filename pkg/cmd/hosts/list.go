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
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type listOptions struct {
	Factory *factory.Factory

	Filter string
	Sort   string
	Paging cmdutil.ListPaging
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdList represents the hosts list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List hosts",
		Annotations: cmdutil.Annotations(falcon.ScopeHostsRead),
		Long: templates.LongDesc(`
            List hosts (devices) running the Falcon sensor.

            --limit is the number of hosts to return (30 by default; set
            page_size in the config to change it), and --all returns every
            match. The CLI fetches the pages itself and stops as soon as it has
            enough, so there is no page token to pass between calls. When more
            hosts match and stdout is a terminal or AI_AGENT is set, a note
            on stderr says how many.

            A walk of more than 10,000 hosts prints a warning on stderr and
            goes on; press Ctrl-C to stop it.`),
		Example: templates.Examples(`
            # List hosts
            falcon hosts list

            # The 10 Linux hosts seen most recently
            falcon hosts list --filter "platform_name:'Linux'" --sort "last_seen.desc" --limit 10

            # Every host, as full device records in JSON lines
            falcon hosts list --all --output jsonl
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmd.Flags().StringVar(&opts.Sort, "sort", "", "Sort expression (e.g. \"hostname.asc\" or \"last_seen.desc\")")
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, hostTableDef)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, hostTableDef)

	return cmd
}

func runList(cmd *cobra.Command, opts *listOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	ios := opts.Factory.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, hosts.MaxListLimit, "hosts")
	res, err := hosts.List(cmd.Context(), client, hosts.ListParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
	}, walk.Page)
	if err := walk.Done(err); err != nil {
		return err
	}

	devices := output.FilterAndSort(res.Devices, hostTableDef, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), hostTableDef, opts.Table.ToOutputTableOptions())
	if err := printer.Print(ios.Out, devices); err != nil {
		return err
	}

	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(res.Devices), res.Total, 0, "hosts")
	}
	return nil
}
