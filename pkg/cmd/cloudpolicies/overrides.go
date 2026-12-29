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

package cloudpolicies

import (
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewOverridesCmd represents the cloud-policies overrides command group.
func NewOverridesCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "overrides",
		Short: "Manage rule overrides",
		Annotations: cmdutil.Annotations(
			falcon.ScopeCloudPoliciesRead,
			falcon.ScopeCloudPoliciesWrite,
		),
		Long: templates.LongDesc(`
            Create, get, and delete rule overrides.
            Overrides allow you to change rule behavior for specific accounts or regions.`),
	}

	cmd.AddCommand(
		newCmdOverridesGet(f),
		newCmdOverridesCreate(f),
		newCmdOverridesDelete(f),
	)
	return cmd
}

var overrideTableDef = &output.TableDefinition{
	Headers: []string{"RULE_ID", "TYPE", "CRN", "REGION", "REASON", "UUID"},
	ID:      "UUID",
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ApimodelsRuleOverride)
		if !ok || r == nil {
			return nil
		}
		return []string{
			r.RuleID,
			deref(r.OverrideType),
			deref(r.Crn),
			deref(r.TargetRegion),
			deref(r.Reason),
			deref(r.UUID),
		}
	},
}

func newCmdOverridesGet(f *factory.Factory) *cobra.Command {
	return cmdutil.NewGetCmd(f, cmdutil.GetCmd[*models.ApimodelsRuleOverride]{
		Arg:         "uuid",
		Noun:        "rule override",
		IDs:         "rule override UUIDs",
		Short:       "Get rule overrides by ID",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesRead),
		Long:        `Get one or more rule overrides by their UUIDs.`,
		Example: templates.Examples(`
			# Get a rule override
			falcon cloud-policies overrides get <uuid>

			# Get several rule overrides, as JSON
			falcon cloud-policies overrides get <uuid> <uuid> --output json
		`),
		Table: overrideTableDef,
		Get:   policies.GetOverrides,
		ID:    func(o *models.ApimodelsRuleOverride) string { return deref(o.UUID) },
	})
}

func newCmdOverridesCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		ruleID       string
		overrideType string
		crn          string
		targetRegion string
		reason       string
		comment      string
		details      string
	}{}

	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a rule override",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long: templates.LongDesc(`
			Create an override that changes how a policy rule applies to one
			cloud resource or account (--crn) in a region. It prints the ID of
			the new override.`),
		Example: templates.Examples(`
            # Disable a rule for a specific account/region
            falcon cloud-policies overrides create --rule-id <uuid> --type disable --crn <crn> --target-region us-east-1 --reason "Not applicable" --comment "Dev account" --details "{}"
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "create a rule override for rule " + opts.ruleID, Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			created, err := policies.CreateOverride(cmd.Context(), client, policies.CreateOverrideParams{
				RuleID:       opts.ruleID,
				OverrideType: opts.overrideType,
				Crn:          opts.crn,
				TargetRegion: opts.targetRegion,
				Reason:       opts.reason,
				Comment:      opts.comment,
				Details:      opts.details,
			})
			if err != nil {
				return err
			}

			if len(created) == 0 {
				return nil
			}
			return cmdutil.PrintCreated(f.IOStreams.Out, createOut, map[string]string{"uuid": created[0]}, created[0])
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &createOut)
	cmd.Flags().StringVar(&opts.ruleID, "rule-id", "", "Rule UUID to override")
	cmd.Flags().StringVar(&opts.overrideType, "type", "", "Override type (disable, severity_change)")
	cmd.Flags().StringVar(&opts.crn, "crn", "", "Cloud resource name / account scope")
	cmd.Flags().StringVar(&opts.targetRegion, "target-region", "*", "Target region ('*' for all)")
	cmd.Flags().StringVar(&opts.reason, "reason", "", "Reason for override")
	cmd.Flags().StringVar(&opts.comment, "comment", "", "Comment")
	cmd.Flags().StringVar(&opts.details, "details", "{}", "Override details JSON")
	_ = cmd.MarkFlagRequired("rule-id")
	_ = cmd.MarkFlagRequired("type")
	_ = cmd.MarkFlagRequired("crn")
	_ = cmd.MarkFlagRequired("reason")
	_ = cmd.MarkFlagRequired("comment")
	return cmd
}

func newCmdOverridesDelete(f *factory.Factory) *cobra.Command {
	return cmdutil.NewDeleteCmd(f, cmdutil.DeleteCmd{
		Arg:         "uuid",
		Noun:        "rule override",
		IDs:         "rule override UUIDs",
		Short:       "Delete rule overrides",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long:        `Delete one or more rule overrides by UUID.`,
		Example: templates.Examples(`
			# Delete a rule override
			falcon cloud-policies overrides delete <uuid>

			# See what a delete would do, then do it without a prompt
			falcon cloud-policies overrides delete <uuid> <uuid> --dry-run
			falcon cloud-policies overrides delete <uuid> <uuid> --yes
		`),
		Delete: policies.DeleteOverrides,
	})
}
