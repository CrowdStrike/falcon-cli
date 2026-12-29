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
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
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
	Sort   string
	Paging cmdutil.ListPaging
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
		Long: templates.LongDesc(`
            List IOM (Indicators of Misconfiguration) findings.

            --limit is the number of findings to return (30 by default; set
            page_size in the config to change it), and --all returns every
            match. The CLI fetches the pages itself and stops as soon as it has
            enough, so there is no page token to pass between calls. When more
            findings match and stdout is a terminal or AI_AGENT is set, a
            note on stderr says how many.

            A walk of more than 10,000 findings prints a warning on stderr and
            goes on; press Ctrl-C to stop it.`),
		Example: templates.Examples(`
            # The first IOM findings (30 by default; set page_size in the config to change it)
            falcon iom list

            # The first 500 high-severity findings
            falcon iom list --filter "severity:'high'" --limit 500

            # Every high-severity finding, as JSON lines
            falcon iom list --all --filter "severity:'high'" --output jsonl
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, iomTableDef.Headers)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, iomTableDef.Headers)

	return cmd
}

func runList(cmd *cobra.Command, opts *listOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	ios := opts.Factory.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, iom.MaxQueryPage, "findings")
	res, err := iom.List(cmd.Context(), client, iom.ListParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	// This endpoint has no depth window, so ErrIncomplete does not happen
	// now; the check keeps the command right if one is added.
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	findings := output.FilterAndSort(res.Findings, iomTableDef, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), iomTableDef, opts.Table.ToOutputTableOptions())
	if err := printer.Print(ios.Out, findings); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(res.Findings), res.Total, 0, "findings")
	}
	return nil
}

var iomTableDef = &output.TableDefinition{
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
