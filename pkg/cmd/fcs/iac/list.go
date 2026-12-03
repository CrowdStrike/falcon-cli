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

package iac

import (
	"context"
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client/cspg_iacapi"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

var iacTableDef = &output.TableDefinition{
	Headers: []string{"DETECTION_ID", "RESOURCE_TYPE", "FILE", "LINE", "RULE_ID", "LAST_DETECTED"},
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ModelsAPIDetectionResponse)
		if !ok {
			return nil
		}
		line := ""
		if r.MisconfiguredLine != nil {
			line = fmt.Sprintf("%d", *r.MisconfiguredLine)
		}
		ruleID := ""
		if r.Rule != nil {
			ruleID = strp(r.Rule.RuleUUID)
		}
		lastDetected := ""
		if r.LastDetected != nil {
			lastDetected = r.LastDetected.String()[:10]
		}
		return []string{strp(r.DetectionUUID), strp(r.ResourceType), strp(r.FileName), line, ruleID, lastDetected}
	},
}

type listOptions struct {
	Factory *factory.Factory
	filter  string
	limit   int64
	offset  int64
	all     bool
	out     string
	Table   cmdutil.TableFormattingOptions
	Client  cmdutil.ClientFilterOptions
}

func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f, limit: 25}

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List IaC detections",
		Long:  templates.LongDesc(`List Infrastructure-as-Code security detections.`),
		Example: templates.Examples(`
            # List IaC detections
            falcon fcs iac list

            # Output as JSON
            falcon fcs iac list --output json

            # Grep for terraform findings
            falcon fcs iac list --grep terraform

            # Fetch every detection, then grep across all of them
            falcon fcs iac list --all --grep terraform
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			// The API documents no maximum page size; PageOffset follows the
			// reported total, so a smaller server-side cap is still paged.
			req := cmdutil.PageRequest{Offset: opts.offset, Limit: opts.limit, MaxLimit: 100, All: opts.all}
			detections, err := cmdutil.PageOffset(cmd.Context(), req, func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPIDetectionResponse, int64, error) {
				p := cspg_iacapi.NewCombinedDetectionsParams().WithContext(ctx)
				p.Filter = cmdutil.StringPtr(opts.filter)
				p.Limit = &limit
				if offset > 0 {
					p.Offset = &offset
				}
				resp, err := falconClient.CspgIacapi.CombinedDetections(p)
				if err != nil || resp.Payload == nil {
					return nil, 0, err
				}
				return resp.Payload.Resources, cmdutil.MetaTotal(resp.Payload.Meta), nil
			})
			if err != nil {
				return cmdutil.HandleAPIError(err, "CombinedDetections")
			}

			resources := output.FilterAndSort(detections, iacTableDef, opts.Client.ToFilterOptions())
			tableOpts := opts.Table.ToOutputTableOptions()
			printer := output.NewPrinter(output.Format(opts.out), iacTableDef, tableOpts)
			return printer.Print(f.IOStreams.Out, resources)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.filter)
	cmdutil.AddPaginationFlags(cmd, &opts.limit, &opts.offset, 25)
	cmdutil.AddAllFlag(cmd, &opts.all, &opts.limit)
	cmdutil.AddOutputFlag(cmd, &opts.out)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)
	return cmd
}
