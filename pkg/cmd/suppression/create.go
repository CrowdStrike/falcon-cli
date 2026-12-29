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

package suppression

import (
	"strconv"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

func NewCmdCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		name, description, domain, subdomain, reason, comment, expires string
		severities                                                     []string
		rules                                                          models.ApimodelsRuleSelectionFilter
		scope                                                          models.SuppressionrulesScopeAssetFilter
	}{}
	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a suppression rule",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long: templates.LongDesc(`
			Create a CSPM suppression rule, which hides the findings of the
			rules it selects on the assets it selects. It prints the ID of the
			new rule.

			The --rule-* flags select the rules, and the scope flags (--account-id,
			--cloud-provider, --region, --resource-type, --resource-id,
			--resource-name, --service-category, --tag, --cloud-group-id) select
			the assets. Each flag is repeatable and takes a comma list. A value
			matches when it is one of the values of its flag, and the flags all
			apply. With no --rule-* flag, the rule applies to all rules; with no
			scope flag, to all assets. It needs at least one of the two.`),
		Example: templates.Examples(`
			# Suppress the findings of one policy rule in one AWS account
			falcon suppression create --name "<name>" --rule-name "<policy rule name>" --cloud-provider aws --account-id <account-id>

			# Accept the risk of every medium finding in a region, until a date
			falcon suppression create --name "<name>" --reason accept-risk --rule-severity medium --region us-west-2 --expiration-date 2027-06-30
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rules := opts.rules
			rules.RuleSeverities = nil
			for _, sev := range opts.severities {
				level, _ := policies.SeverityLevel(sev)
				rules.RuleSeverities = append(rules.RuleSeverities, strconv.FormatInt(level, 10))
			}
			p := suppression.CreateParams{
				Name:              opts.name,
				Description:       opts.description,
				Domain:            opts.domain,
				Subdomain:         opts.subdomain,
				SuppressionReason: opts.reason,
				Comment:           opts.comment,
				Rules:             rules,
				Scope:             opts.scope,
			}
			body := suppression.CreateBody(p)
			if body.RuleSelectionFilter == nil && body.ScopeAssetFilter == nil {
				return cmdutil.FlagErrorf("give at least one rule filter (--rule-*) or scope filter flag: a suppression rule for all rules on all assets is not allowed")
			}
			for _, tag := range opts.scope.Tags {
				if k, _, ok := strings.Cut(tag, "="); !ok || k == "" {
					return cmdutil.FlagErrorf("invalid --tag %q: use key=value", tag)
				}
			}
			if opts.expires != "" {
				var err error
				if p.Expires, err = suppression.ExpirationDate(opts.expires); err != nil {
					return cmdutil.FlagErrorf("invalid --expiration-date: %v", err)
				}
			}

			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "create suppression rule " + strconv.Quote(opts.name), Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			ids, err := suppression.Create(cmd.Context(), falconClient, p)
			if err != nil {
				return err
			}

			if len(ids) == 0 {
				return nil
			}
			return cmdutil.PrintRecord(f.IOStreams.Out, createOut, map[string]string{"id": ids[0]}, ids[0])
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &createOut)
	fl := cmd.Flags()
	fl.StringVar(&opts.name, "name", "", "Name of the suppression rule")
	fl.StringVar(&opts.description, "description", "", "Description of the suppression rule")
	fl.StringVar(&opts.domain, "domain", "CSPM", "Rule domain")
	fl.StringVar(&opts.subdomain, "subdomain", "IOM", "Rule subdomain")
	cmdutil.StringChoiceVar(cmd, &opts.reason, "reason", "false-positive", "Suppression reason", suppression.Reasons)
	fl.StringVar(&opts.comment, "comment", "", "Suppression comment")
	fl.StringVar(&opts.expires, "expiration-date", "", "Date the suppression ends, YYYY-MM-DD (the end of the day, UTC) or RFC 3339")

	fl.StringSliceVar(&opts.rules.RuleIds, "rule-id", nil, "Policy rule UUIDs to suppress")
	fl.StringSliceVar(&opts.rules.RuleNames, "rule-name", nil, "Policy rule names to suppress")
	cmdutil.StringSliceChoiceVar(cmd, &opts.severities, "rule-severity", "Policy rule severities to suppress", policies.Severities)
	cmdutil.StringSliceChoiceVar(cmd, &opts.rules.RuleProviders, "rule-provider", "Policy rule providers to suppress", policies.Providers)
	cmdutil.StringSliceChoiceVar(cmd, &opts.rules.RuleOrigins, "rule-origin", "Policy rule origins to suppress", suppression.RuleOrigins)
	fl.StringSliceVar(&opts.rules.RuleServices, "rule-service", nil, "Policy rule services to suppress, such as EC2")
	fl.StringSliceVar(&opts.rules.RuleResourceTypeNames, "rule-resource-type", nil, "Policy rule resource type names to suppress")
	fl.StringSliceVar(&opts.rules.RuleRiskFactors, "rule-risk-factor", nil, "Policy rule risk factors to suppress")

	fl.StringSliceVar(&opts.scope.AccountIds, "account-id", nil, "Cloud account IDs to suppress findings on")
	cmdutil.StringSliceChoiceVar(cmd, &opts.scope.CloudProviders, "cloud-provider", "Cloud providers to suppress findings on", suppression.CloudProviders)
	fl.StringSliceVar(&opts.scope.Regions, "region", nil, "Regions to suppress findings in, such as us-east-1")
	fl.StringSliceVar(&opts.scope.ResourceTypes, "resource-type", nil, "Resource types to suppress findings on, such as AWS::EC2::Instance")
	fl.StringSliceVar(&opts.scope.ResourceIds, "resource-id", nil, "Resource IDs to suppress findings on")
	fl.StringSliceVar(&opts.scope.ResourceNames, "resource-name", nil, "Resource names to suppress findings on")
	fl.StringSliceVar(&opts.scope.ServiceCategories, "service-category", nil, "Service categories to suppress findings on")
	fl.StringSliceVar(&opts.scope.Tags, "tag", nil, "Resource tags to suppress findings on, as key=value")
	fl.StringSliceVar(&opts.scope.CloudGroupIds, "cloud-group-id", nil, "Cloud group IDs to suppress findings on")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}
