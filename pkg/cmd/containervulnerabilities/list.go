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
	"fmt"
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/vulnerabilities"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

var vulnTableDef = &output.TableDefinition{
	Headers: []string{"CVE_ID", "SEVERITY", "CVSS", "IMAGES_IMPACTED", "CONTAINERS_IMPACTED", "REMEDIATION"},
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
		return []string{falcon.Deref(r.CveID), falcon.Deref(r.Severity), cvss, images, containers, remediation}
	},
}

type listOptions struct {
	Factory    *factory.Factory
	filter     string
	limit      int64
	offset     int64
	all        bool
	maxResults int64
	out        string
	Table      cmdutil.TableFormattingOptions
	Client     cmdutil.ClientFilterOptions
}

func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f, limit: 25}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List container vulnerabilities",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Falcon Container Image: Read"},
		Long:        templates.LongDesc(`List container image vulnerabilities detected by Falcon.`),
		Example: templates.Examples(`
            # List all container vulnerabilities
            falcon container-vulnerabilities list

            # Filter by severity
            falcon container-vulnerabilities list --filter "severity:'CRITICAL'"

            # Output as JSON
            falcon container-vulnerabilities list --output json

            # Fetch every critical vulnerability
            falcon container-vulnerabilities list --all --filter "severity:'CRITICAL'"
        `),
		RunE: func(cmd *cobra.Command, args []string) error {
			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			vulns, err := vulnerabilities.List(cmd.Context(), falconClient, vulnerabilities.ListParams{
				Filter:     opts.filter,
				Limit:      opts.limit,
				Offset:     opts.offset,
				All:        opts.all,
				MaxResults: opts.maxResults,
			})
			incomplete, ok := cmdutil.Truncated(err, "vulnerabilities")
			if !ok {
				return incomplete
			}

			tableOpts := opts.Table.ToOutputTableOptions()
			printer := output.NewPrinter(output.Format(opts.out), vulnTableDef, tableOpts)

			resources := output.FilterAndSort(vulns, vulnTableDef, opts.Client.ToFilterOptions())
			if err := printer.Print(f.IOStreams.Out, resources); err != nil {
				return err
			}
			return incomplete
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.filter)
	cmdutil.AddPaginationFlags(cmd, &opts.limit, &opts.offset, 25)
	cmdutil.AddAllFlag(cmd, &opts.all, &opts.limit)
	cmdutil.AddMaxResultsFlag(cmd, &opts.maxResults, &opts.all)
	cmdutil.AddOutputFlag(cmd, &opts.out)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)
	return cmd
}
