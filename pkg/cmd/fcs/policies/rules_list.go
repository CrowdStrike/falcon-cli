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

package policies

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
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

// NewCmdRulesList represents the fcs policies rules list command.
func NewCmdRulesList(f *factory.Factory) *cobra.Command {
	opts := &rulesListOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List policy rules",
		Long:  templates.LongDesc(`List Falcon Cloud Security policy rules with optional FQL filtering.`),
		Example: templates.Examples(`
            # List all rules
            falcon fcs policies rules list

            # Filter by provider
            falcon fcs policies rules list --filter "rule_provider:'AWS'"

            # Filter by severity and origin
            falcon fcs policies rules list --filter "rule_severity:'Critical'+rule_origin:'Custom'"

            # Sort by name
            falcon fcs policies rules list --sort "rule_name.asc" --limit 50

            # Fetch every AWS rule
            falcon fcs policies rules list --all --filter "rule_provider:'AWS'"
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

	// First query for IDs
	req := cmdutil.PageRequest{Offset: opts.Offset, Limit: opts.Limit, MaxLimit: 500, All: opts.All}
	ids, err := cmdutil.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		p := cloud_policies.NewQueryRuleParams().WithContext(ctx)
		p.Limit = &limit
		p.Offset = &offset
		p.Filter = cmdutil.StringPtr(opts.Filter)
		p.Sort = cmdutil.StringPtr(opts.Sort)
		resp, err := client.CloudPolicies.QueryRule(p)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, cmdutil.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return cmdutil.HandleAPIError(err, "query policy rules")
	}

	if len(ids) == 0 {
		printer := output.NewPrinter(output.Format(opts.Output), ruleTableDef)
		return printer.Print(opts.Factory.IOStreams.Out, nil)
	}

	// Then get full entities
	resources, err := cmdutil.FetchBatched(ctx, ids, cmdutil.BatchOptions{Size: cmdutil.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.ApimodelsRule, error) {
		p := cloud_policies.NewGetRuleParams().WithContext(ctx)
		p.Ids = batch
		resp, err := client.CloudPolicies.GetRule(p)
		if err != nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return cmdutil.HandleAPIError(err, "get policy rules")
	}

	resources = output.FilterAndSort(resources, ruleTableDef, opts.Client.ToFilterOptions())

	tableOpts := opts.Table.ToOutputTableOptions()
	printer := output.NewPrinter(output.Format(opts.Output), ruleTableDef, tableOpts)
	return printer.Print(opts.Factory.IOStreams.Out, resources)
}
