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
	"errors"
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/iac"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

var iacTableDef = &output.TableDefinition{
	Headers: []string{"RESOURCE_TYPE", "FILE", "LINE", "RULE_ID", "LAST_DETECTED", "DETECTION_UUID"},
	ID:      "DETECTION_UUID",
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
		return []string{strp(r.ResourceType), strp(r.FileName), line, ruleID, lastDetected, strp(r.DetectionUUID)}
	},
}

type listOptions struct {
	Factory *factory.Factory
	Filter  string
	Paging  cmdutil.ListPaging
	Output  string
	Table   cmdutil.TableFormattingOptions
	Client  cmdutil.ClientFilterOptions
}

func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List IaC detections",
		Annotations: cmdutil.Annotations(falcon.ScopeIaCRead),
		Long: templates.LongDesc(`
			List Infrastructure-as-Code security detections.

			--limit is the number of detections to return (30 by default; set
			page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself. When more detections match
			and stdout is a terminal or AI_AGENT is set, a note on stderr says
			how many.

			The API can read only the first 10,000 matches: when more match,
			--all and a --limit above 10,000 fail before they print anything.
			Narrow --filter to see the rest.`),
		Example: templates.Examples(`
            # The first detections (30 by default; set page_size in the config to change it)
            falcon iac list

            # Output as JSON
            falcon iac list --output json

            # Grep for terraform findings
            falcon iac list --grep terraform

            # Every high severity detection, then grep across all of them
            falcon iac list --all --filter "severity:'High'" --grep terraform
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, iacTableDef)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, iacTableDef)
	return cmd
}

func runList(cmd *cobra.Command, opts *listOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}
	ios := opts.Factory.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, iac.MaxPage, "detections")
	detections, total, err := iac.List(cmd.Context(), client, iac.ListParams{
		Filter: opts.Filter,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	// ErrIncomplete means the walk got to the window only after the first
	// page: print what it got, then fail.
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	shown := output.FilterAndSort(detections, iacTableDef, opts.Client.ToFilterOptions())
	if err := output.NewPrinter(output.Format(opts.Output), iacTableDef, opts.Table.ToOutputTableOptions()).Print(ios.Out, shown); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(detections), total, iac.MaxDepth, "detections")
	}
	return nil
}
