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

package iom

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/iom"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type listOptions struct {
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

// NewCmdList represents the iom list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List IOM findings",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudDetectionsRead),
		Long:        templates.LongDesc(`List IOM (Indicators of Misconfiguration) findings.`),
		Example: templates.Examples(`
            # List IOM findings
            falcon iom list

            # Filter by severity
            falcon iom list --filter "severity:'high'"

            # Fetch every matching finding
            falcon iom list --all --filter "severity:'high'"
        `),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runList(cmd.Context(), opts)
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

func runList(ctx context.Context, opts *listOptions) error {
	if !opts.All && opts.Limit > iom.MaxListLimit {
		return cmdutil.FlagErrorf("--limit %d exceeds the maximum of %d for iom list", opts.Limit, iom.MaxListLimit)
	}

	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	resources, err := iom.List(ctx, client, iom.ListParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Limit,
		Offset: opts.Offset,
		All:    opts.All,
	})
	if err != nil {
		return err
	}

	def := &output.TableDefinition{
		Headers: []string{"ID", "RULE_ID", "SEVERITY", "RESOURCE_ID", "STATUS", "CREATED"},
		RowFunc: func(item any) []string {
			e, ok := item.(*models.EvaluationsEvaluation)
			if !ok || e == nil {
				return []string{"", "", "", "", "", ""}
			}

			var ruleID, severity, status, created string
			if e.Evaluation != nil {
				severity = e.Evaluation.Severity
				status = e.Evaluation.Status
				created = cmdutil.FormatDate(&e.Evaluation.Created)
				if e.Evaluation.Rule != nil {
					ruleID = e.Evaluation.Rule.ID
				}
			}

			var resourceID string
			if e.Resource != nil {
				resourceID = e.Resource.ResourceID
			}

			return []string{e.ID, ruleID, severity, resourceID, status, created}
		},
	}

	resources = output.FilterAndSort(resources, def, opts.Client.ToFilterOptions())

	printer := output.NewPrinter(output.Format(opts.Output), def, opts.Table.ToOutputTableOptions())
	return printer.Print(opts.Factory.IOStreams.Out, resources)
}
