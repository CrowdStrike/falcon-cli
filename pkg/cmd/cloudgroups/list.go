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

package cloudgroups

import (
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/groups"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// listOptions are the flags of cloud-groups list.
type listOptions struct {
	Filter string
	Paging cmdutil.ListPaging
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List cloud groups",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudGroupsRead),
		Long: templates.LongDesc(`
			List Falcon Cloud Security asset groups.

			--limit is the number of groups to return (30 by default; set
			page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself. When more groups match and
			stdout is a terminal or AI_AGENT is set, a note on stderr says
			how many.`),
		Example: templates.Examples(`
            # The first cloud groups (30 by default; set page_size in the config to change it)
            falcon cloud-groups list

            # Filter by environment (use 'falcon cloud-groups aggregate --group-by environment' to see the values)
            falcon cloud-groups list --filter "environment:'production'"

            # Combine filters
            falcon cloud-groups list --filter "environment:'production'+business_unit:'payments'"

            # Output as JSON
            falcon cloud-groups list --output json

            # Every group
            falcon cloud-groups list --all
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, f, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, groupTableDef)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, groupTableDef)
	return cmd
}

func runList(cmd *cobra.Command, f *factory.Factory, opts *listOptions) error {
	client, err := f.FalconClient()
	if err != nil {
		return err
	}
	ios := f.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, groups.MaxPage, "groups")
	resources, total, err := groups.List(cmd.Context(), client, groups.ListParams{
		Filter: opts.Filter,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	if err := output.NewPrinter(output.Format(opts.Output), groupTableDef, opts.Table.ToOutputTableOptions()).Print(ios.Out, output.FilterAndSort(resources, groupTableDef, opts.Client.ToFilterOptions())); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(resources), total, 0, "groups")
	}
	return nil
}
