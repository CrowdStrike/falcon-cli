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

package suppression

import (
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

var (
	listShortDesc = `List cloud security suppression rules`
	listLongDesc  = templates.LongDesc(`
        List Falcon Cloud Security suppression rules.

        Rule IDs are queried first, then resolved to full rule details.

			--limit is the number of rules to return (30 by default; set
			page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself. When more rules match and
			stdout is a terminal or AI_AGENT is set, a note on stderr says
			how many.`)
	listExamples = templates.Examples(`
        # The first suppression rules (30 by default; set page_size in the config to change it)
        falcon suppression list

        # The 10 most recently created suppression rules
        falcon suppression list --limit 10 --sort created_at.desc

        # Filter suppression rules with FQL
        falcon suppression list --filter "name:*'*dev*'"

        # Every suppression rule
        falcon suppression list --all
    `)
)

type listOptions struct {
	Factory *factory.Factory

	Filter string
	Paging cmdutil.ListPaging
	Sort   string
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdList represents the suppression list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       listShortDesc,
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesRead),
		Long:        listLongDesc,
		Example:     listExamples,
		Args:        cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, suppressionTable.Headers)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, suppressionTable.Headers)

	return cmd
}

func runList(cmd *cobra.Command, opts *listOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}
	ios := opts.Factory.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, suppression.MaxPage, "rules")
	rules, total, err := suppression.List(cmd.Context(), client, suppression.ListParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	shown := output.FilterAndSort(rules, suppressionTable, opts.Client.ToFilterOptions())
	if err := output.NewPrinter(output.Format(opts.Output), suppressionTable, opts.Table.ToOutputTableOptions()).Print(ios.Out, shown); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(rules), total, 0, "rules")
	}
	return nil
}
