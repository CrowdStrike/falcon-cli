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

package containervulnerabilities

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/vulnerabilities"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

var vulnTableDef = &output.TableDefinition{
	Headers: []string{"SEVERITY", "CVSS", "IMAGES_IMPACTED", "CONTAINERS_IMPACTED", "REMEDIATION", "CVE_ID"},
	ID:      "CVE_ID",
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ModelsAPIVulnerabilityCombined)
		if !ok {
			return nil
		}
		cvss := ""
		if r.CvssScore != nil {
			cvss = fmt.Sprintf("%.1f", *r.CvssScore)
		}
		images := ""
		if r.ImagesImpacted != nil {
			images = strconv.FormatInt(*r.ImagesImpacted, 10)
		}
		containers := ""
		if r.ContainersImpacted != nil {
			containers = strconv.FormatInt(*r.ContainersImpacted, 10)
		}
		remediation := "false"
		if r.RemediationAvailable != nil && *r.RemediationAvailable {
			remediation = "true"
		}
		return []string{falcon.Deref(r.Severity), cvss, images, containers, remediation, falcon.Deref(r.CveID)}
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
		Annotations: cmdutil.Annotations(falcon.ScopeContainerImageRead),
		Short:       "List container vulnerabilities",
		Long: templates.LongDesc(`
			List container image vulnerabilities detected by Falcon.

			--limit is the number of vulnerabilities to return (30 by default;
			set page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself. When more vulnerabilities
			match and stdout is a terminal or AI_AGENT is set, a note on
			stderr says how many.

			The API can read only the first 10,000 matches: when more match,
			--all and a --limit above 10,000 fail before they print anything.
			Narrow --filter to see the rest.`),
		Example: templates.Examples(`
            # The first vulnerabilities (30 by default; set page_size in the config to change it)
            falcon container-vulnerabilities list

            # Filter by severity
            falcon container-vulnerabilities list --filter "severity:'CRITICAL'"

            # The first 500, as JSON lines
            falcon container-vulnerabilities list --limit 500 --output jsonl

            # Every critical vulnerability
            falcon container-vulnerabilities list --all --filter "severity:'CRITICAL'"
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, vulnTableDef)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, vulnTableDef)
	return cmd
}

func runList(cmd *cobra.Command, opts *listOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}
	ios := opts.Factory.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, vulnerabilities.MaxPage, "vulnerabilities")
	vulns, total, err := vulnerabilities.List(cmd.Context(), client, vulnerabilities.ListParams{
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

	shown := output.FilterAndSort(vulns, vulnTableDef, opts.Client.ToFilterOptions())
	if err := output.NewPrinter(output.Format(opts.Output), vulnTableDef, opts.Table.ToOutputTableOptions()).Print(ios.Out, shown); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(vulns), total, vulnerabilities.MaxDepth, "vulnerabilities")
	}
	return nil
}
