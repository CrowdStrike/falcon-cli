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

package cloudpolicies

import (
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type rulesListOptions struct {
	Factory *factory.Factory

	Filter string
	Paging cmdutil.ListPaging
	Sort   string
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdRulesList represents the cloud-policies rules list command.
func NewCmdRulesList(f *factory.Factory) *cobra.Command {
	opts := &rulesListOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List policy rules",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesRead),
		Long: templates.LongDesc(`
			List Falcon Cloud Security policy rules with optional FQL filtering.

			--limit is the number of rules to return (30 by default; set
			page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself. When more rules match and
			stdout is a terminal or AI_AGENT is set, a note on stderr says
			how many.`) + cmdutil.ColumnsHelp(cmdutil.ColumnGroup{Label: "All", Columns: ruleTableDef.Headers}),
		Example: templates.Examples(`
            # The first rules (30 by default; set page_size in the config to change it)
            falcon cloud-policies rules list

            # Filter by provider
            falcon cloud-policies rules list --filter "rule_provider:'AWS'"

            # Filter by severity and origin
            falcon cloud-policies rules list --filter "rule_severity:'Critical'+rule_origin:'Custom'"

            # The first 50 by name
            falcon cloud-policies rules list --sort "rule_name|asc" --limit 50

            # Every AWS rule
            falcon cloud-policies rules list --all --filter "rule_provider:'AWS'"
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRulesList(cmd, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, ruleTableDef.Headers)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, ruleTableDef.Headers)

	return cmd
}

func runRulesList(cmd *cobra.Command, opts *rulesListOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}
	ios := opts.Factory.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, policies.MaxPage, "rules")
	resources, total, err := policies.ListRules(cmd.Context(), client, policies.ListRulesParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	shown := output.FilterAndSort(resources, ruleTableDef, opts.Client.ToFilterOptions())
	if err := output.NewPrinter(output.Format(opts.Output), ruleTableDef, opts.Table.ToOutputTableOptions()).Print(ios.Out, shown); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(resources), total, 0, "rules")
	}
	return nil
}
