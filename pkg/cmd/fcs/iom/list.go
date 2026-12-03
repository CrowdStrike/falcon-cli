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
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_detections"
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

// NewCmdList represents the fcs iom list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List IOM findings",
		Long:  templates.LongDesc(`List IOM (Indicators of Misconfiguration) findings.`),
		Example: templates.Examples(`
            # List IOM findings
            falcon fcs iom list

            # Filter by severity
            falcon fcs iom list --filter "severity:'high'"

            # Fetch every matching finding
            falcon fcs iom list --all --filter "severity:'high'"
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

// maxQueryLimit is the largest page the IOM queries endpoint returns.
const maxQueryLimit = int64(1000)

func runList(ctx context.Context, opts *listOptions) error {
	const maxLimit = int64(100)
	if !opts.All && opts.Limit > maxLimit {
		return fmt.Errorf("--limit %d exceeds the maximum of %d for iom list", opts.Limit, maxLimit)
	}

	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	// The queries endpoint pages with an after token; --offset only applies
	// to a single page, as the API accepts one or the other.
	queryPage := func(ctx context.Context, after string, limit int64) ([]string, string, error) {
		p := cloud_security_detections.NewCspmEvaluationsIomQueriesParams().WithContext(ctx)
		p.Limit = &limit
		p.Filter = cmdutil.StringPtr(opts.Filter)
		p.Sort = cmdutil.StringPtr(opts.Sort)
		if opts.All {
			p.After = cmdutil.StringPtr(after)
		} else {
			p.Offset = &opts.Offset
		}
		resp, err := client.CloudSecurityDetections.CspmEvaluationsIomQueries(p)
		if err != nil || resp.Payload == nil {
			return nil, "", err
		}
		var next string
		if resp.Payload.Meta != nil {
			next = resp.Payload.Meta.Next
		}
		return resp.Payload.Resources, next, nil
	}

	var ids []string
	if opts.All {
		ids, err = cmdutil.PageToken(ctx, cmdutil.ClampLimit(opts.Limit, maxQueryLimit), queryPage)
	} else {
		ids, _, err = queryPage(ctx, "", opts.Limit)
	}
	if err != nil {
		return cmdutil.HandleAPIError(err, "query IOM findings")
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

	tableOpts := opts.Table.ToOutputTableOptions()
	printer := output.NewPrinter(output.Format(opts.Output), def, tableOpts)

	if len(ids) == 0 {
		return printer.Print(opts.Factory.IOStreams.Out, []*models.EvaluationsEvaluation{})
	}

	resources, err := cmdutil.FetchBatched(ctx, ids, cmdutil.BatchOptions{Size: cmdutil.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.EvaluationsEvaluation, error) {
		p := cloud_security_detections.NewCspmEvaluationsIomEntitiesParams().WithContext(ctx)
		p.Ids = batch
		resp, err := client.CloudSecurityDetections.CspmEvaluationsIomEntities(p)
		if err != nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return cmdutil.HandleAPIError(err, "get IOM findings")
	}

	resources = output.FilterAndSort(resources, def, opts.Client.ToFilterOptions())

	return printer.Print(opts.Factory.IOStreams.Out, resources)
}
