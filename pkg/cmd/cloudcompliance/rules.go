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

const rulesListLong = `
	List compliance posture summaries for individual policy rules.

	--limit is the number of rules to return (30 by default; set
	page_size in the config to change it), and --all returns every
	match. The CLI fetches the pages itself. When more rules match and
	stdout is a terminal or AI_AGENT is set, a note on stderr says how
	many.

	--filter selects the rules. It accepts the policy rule fields
	(rule_*), such as rule_provider, rule_severity and
	rule_compliance_framework. It does not accept posture fields such as
	cloud_provider.`

var rulesTable = &output.TableDefinition{
	Headers: []string{"TITLE", "PROVIDER", "PASS", "FAIL", "SCORE", "ID"},
	ID:      "ID",
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ComplianceRulePostureSummary)
		if !ok {
			return nil
		}
		var pass, fail, score string
		if r.Posture != nil {
			pass = i32(r.Posture.Passing)
			fail = i32(r.Posture.Failing)
			score = i32p(r.Posture.Score)
		}
		return []string{str(r.Name), str(r.Provider), pass, fail, score, str(r.ID)}
	},
}

// NewCmdRules represents the compliance rules command.
// NewCmdRules represents the cloud-compliance rules command group.
func NewCmdRules(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Query compliance posture by rule",
		Annotations: cmdutil.Annotations(
			falcon.ScopeCloudAssetsRead,
			falcon.ScopeCloudPoliciesRead,
		),
	}
	cmd.AddCommand(newCmdRulesList(f), newCmdRulesGet(f))
	return cmd
}

func newCmdRulesList(f *factory.Factory) *cobra.Command {
	opts := &posturesOptions{}
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List compliance posture summaries by rule",
		Annotations: cmdutil.Annotations(
			falcon.ScopeCloudAssetsRead,
			falcon.ScopeCloudPoliciesRead,
		),
		Long: templates.LongDesc(rulesListLong),
		Example: templates.Examples(`
			# The first rules (30 by default; set page_size in the config to change it)
			falcon cloud-compliance rules list

			# Every Azure rule
			falcon cloud-compliance rules list --all --filter "rule_provider:'Azure'"
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPostures(cmd.Context(), f, opts, rulesList)
		},
	}
	addPosturesFlags(cmd, opts, rulesList.table)
	return cmd
}

func newCmdRulesGet(f *factory.Factory) *cobra.Command {
	return cmdutil.NewGetCmd(f, cmdutil.GetCmd[*models.ComplianceRulePostureSummary]{
		Arg:         "id",
		Noun:        "rule",
		IDs:         "rule IDs",
		Short:       "Get compliance posture summaries by rule ID",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudAssetsRead),
		Long:        `Get the compliance posture summaries of one or more policy rules, by rule ID. An ID that matches nothing is reported after the records found, and the exit status is 1. When no ID matches, the error says to check the IDs and the tenant's compliance posture feature.`,
		Example: templates.Examples(`
			# Two rules
			falcon cloud-compliance rules get <id> <id>

			# Every Azure rule
			falcon cloud-compliance rules list --all --filter "rule_provider:'Azure'" --columns id --no-headers | falcon cloud-compliance rules get -
		`),
		Table: rulesTable,
		Get: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*models.ComplianceRulePostureSummary, error) {
			found, _, err := compliance.RulePostures(ctx, c, compliance.PosturesParams{IDs: ids}, nil)
			return found, err
		},
		ID: func(s *models.ComplianceRulePostureSummary) string { return str(s.ID) },
	})
}

var rulesList = posturesList[*models.ComplianceRulePostureSummary]{
	noun:    "rules",
	pageMax: compliance.MaxIDsPage,
	table:   rulesTable,
	list: func(ctx context.Context, f *factory.Factory, p compliance.PosturesParams, onPage func(fetched, total int64) error) ([]*models.ComplianceRulePostureSummary, int64, error) {
		client, err := f.FalconClient()
		if err != nil {
			return nil, 0, err
		}
		return compliance.RulePostures(ctx, client, p, onPage)
	},
}
