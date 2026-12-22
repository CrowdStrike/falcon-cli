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
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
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
	Limit  int64
	Offset int64
	All    bool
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
		Long:        templates.LongDesc(`List Falcon Cloud Security policy rules with optional FQL filtering.`),
		Example: templates.Examples(`
            # List all rules
            falcon cloud-policies rules list

            # Filter by provider
            falcon cloud-policies rules list --filter "rule_provider:'AWS'"

            # Filter by severity and origin
            falcon cloud-policies rules list --filter "rule_severity:'Critical'+rule_origin:'Custom'"

            # Sort by name
            falcon cloud-policies rules list --sort "rule_name.asc" --limit 50

            # Fetch every AWS rule
            falcon cloud-policies rules list --all --filter "rule_provider:'AWS'"
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRulesList(cmd.Context(), opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddPaginationFlags(cmd, &opts.Limit, &opts.Offset, 100)
	cmdutil.AddAllFlag(cmd, &opts.All, &opts.Limit)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)

	return cmd
}

func runRulesList(ctx context.Context, opts *rulesListOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	resources, err := policies.ListRules(ctx, client, policies.ListRulesParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Limit,
		Offset: opts.Offset,
		All:    opts.All,
	})
	if err != nil {
		return err
	}

	// A nil result means the query matched no IDs; print it without the
	// client-side filters and table options.
	if resources == nil {
		printer := output.NewPrinter(output.Format(opts.Output), ruleTableDef)
		return printer.Print(opts.Factory.IOStreams.Out, nil)
	}

	resources = output.FilterAndSort(resources, ruleTableDef, opts.Client.ToFilterOptions())

	tableOpts := opts.Table.ToOutputTableOptions()
	printer := output.NewPrinter(output.Format(opts.Output), ruleTableDef, tableOpts)
	return printer.Print(opts.Factory.IOStreams.Out, resources)
}
