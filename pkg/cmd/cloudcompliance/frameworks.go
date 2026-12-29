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

package cloudcompliance

import (
	"context"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/compliance"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

const frameworksListLong = `
	List compliance posture summaries by compliance framework.

	--limit is the number of frameworks to return (30 by default; set
	page_size in the config to change it), and --all returns every
	match. The CLI fetches the pages itself. When more frameworks match
	and stdout is a terminal or AI_AGENT is set, a note on stderr says
	how many.

	--filter selects the frameworks. It accepts the framework fields
	compliance_framework_name, compliance_framework_version and
	compliance_framework_authority. It does not accept posture fields
	such as cloud_provider.`

var frameworksTable = &output.TableDefinition{
	Headers: []string{"FRAMEWORK", "SCORE", "PASS", "FAIL", "TOTAL", "ID"},
	ID:      "ID",
	RowFunc: func(item any) []string {
		f, ok := item.(*models.ComplianceFrameworkSummary)
		if !ok {
			return nil
		}
		name := frameworkName(str(f.Name), str(f.Version))
		var score, pass, fail, total string
		if f.Posture != nil {
			score = i32p(f.Posture.Score)
			pass = i32(f.Posture.Passing)
			fail = i32(f.Posture.Failing)
			total = i32(f.Posture.Passing + f.Posture.Failing + f.Posture.Suppressed)
		}
		return []string{name, score, pass, fail, total, str(f.ID)}
	},
}

// frameworkName adds the version to a framework's name, unless the name
// already ends with it, as most built-in names do ("PCI DSS v4.0").
func frameworkName(name, version string) string {
	if version == "" || strings.HasSuffix(name, version) {
		return name
	}
	return name + " " + version
}

// NewCmdFrameworks represents the cloud-compliance frameworks command group.
func NewCmdFrameworks(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "frameworks",
		Short: "Query compliance posture by framework",
		Annotations: cmdutil.Annotations(
			falcon.ScopeCloudAssetsRead,
			falcon.ScopeCloudPoliciesRead,
		),
	}
	cmd.AddCommand(newCmdFrameworksList(f), newCmdFrameworksGet(f))
	return cmd
}

func newCmdFrameworksList(f *factory.Factory) *cobra.Command {
	opts := &posturesOptions{}
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List compliance posture summaries by framework",
		Annotations: cmdutil.Annotations(
			falcon.ScopeCloudAssetsRead,
			falcon.ScopeCloudPoliciesRead,
		),
		Long: templates.LongDesc(frameworksListLong),
		Example: templates.Examples(`
			# The first frameworks (30 by default; set page_size in the config to change it)
			falcon cloud-compliance frameworks list

			# Every CIS framework
			falcon cloud-compliance frameworks list --all --filter "compliance_framework_authority:'CIS'"
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPostures(cmd.Context(), f, opts, frameworksList)
		},
	}
	addPosturesFlags(cmd, opts, frameworksList.table)
	return cmd
}

func newCmdFrameworksGet(f *factory.Factory) *cobra.Command {
	return cmdutil.NewGetCmd(f, cmdutil.GetCmd[*models.ComplianceFrameworkSummary]{
		Arg:         "id",
		Noun:        "framework",
		IDs:         "framework IDs",
		Short:       "Get compliance posture summaries by framework ID",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudAssetsRead),
		Long:        `Get the compliance posture summaries of one or more frameworks, by framework ID. An ID that matches nothing is reported after the records found, and the exit status is 1. When no ID matches, the error says to check the IDs and the tenant's compliance posture feature.`,
		Example: templates.Examples(`
			# Two frameworks
			falcon cloud-compliance frameworks get <id> <id>

			# The CIS frameworks
			falcon cloud-compliance frameworks list --all --filter "compliance_framework_authority:'CIS'" --columns id --no-headers | falcon cloud-compliance frameworks get -
		`),
		Table: frameworksTable,
		Get: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.ComplianceFrameworkSummary, error) {
			found, _, err := compliance.FrameworkPostures(ctx, c, compliance.PosturesParams{IDs: ids}, nil)
			return found, err
		},
		ID: func(s *models.ComplianceFrameworkSummary) string { return str(s.ID) },
	})
}

var frameworksList = posturesList[*models.ComplianceFrameworkSummary]{
	noun:    "frameworks",
	pageMax: compliance.MaxIDsPage,
	table:   frameworksTable,
	list: func(ctx context.Context, f *factory.Factory, p compliance.PosturesParams, onPage func(fetched, total int64) error) ([]*models.ComplianceFrameworkSummary, int64, error) {
		client, err := f.FalconClient()
		if err != nil {
			return nil, 0, err
		}
		return compliance.FrameworkPostures(ctx, client, p, onPage)
	},
}
