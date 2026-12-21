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
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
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
		Annotations: map[string]string{
			cmdutil.AnnotationScopes: "Cloud Security Policies: Read\n" +
				"Cloud Security Policies: Write",
		},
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
	Headers: []string{"UUID", "RULE_ID", "TYPE", "CRN", "REGION", "REASON"},
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ApimodelsRuleOverride)
		if !ok || r == nil {
			return nil
		}
		return []string{
			deref(r.UUID),
			r.RuleID,
			deref(r.OverrideType),
			deref(r.Crn),
			deref(r.TargetRegion),
			deref(r.Reason),
		}
	},
}

func newCmdOverridesGet(f *factory.Factory) *cobra.Command {
	var ids []string
	var out string

	cmd := &cobra.Command{
		Use:         "get",
		Short:       "Get rule overrides by ID",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Policies: Read"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			overrides, err := policies.GetOverrides(cmd.Context(), client, ids)
			if err != nil {
				return err
			}

			printer := output.NewPrinter(output.Format(out), overrideTableDef)
			return printer.Print(f.IOStreams.Out, overrides)
		},
	}

	cmdutil.AddIDsFlag(cmd, &ids, true)
	cmdutil.AddOutputFlag(cmd, &out)
	return cmd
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

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a rule override",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Policies: Write"},
		Example: templates.Examples(`
            # Disable a rule for a specific account/region
            falcon cloud-policies overrides create --rule-id <uuid> --type disable --crn <crn> --target-region us-east-1 --reason "Not applicable" --comment "Dev account" --details "{}"
        `),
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

			if len(created) > 0 {
				fmt.Fprintf(f.IOStreams.Out, "Created rule override: %s\n", created[0])
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&opts.ruleID, "rule-id", "", "Rule UUID to override (required)")
	cmd.Flags().StringVar(&opts.overrideType, "type", "", "Override type (disable, severity_change) (required)")
	cmd.Flags().StringVar(&opts.crn, "crn", "", "Cloud resource name / account scope (required)")
	cmd.Flags().StringVar(&opts.targetRegion, "target-region", "*", "Target region ('*' for all)")
	cmd.Flags().StringVar(&opts.reason, "reason", "", "Reason for override (required)")
	cmd.Flags().StringVar(&opts.comment, "comment", "", "Comment (required)")
	cmd.Flags().StringVar(&opts.details, "details", "{}", "Override details JSON")
	_ = cmd.MarkFlagRequired("rule-id")
	_ = cmd.MarkFlagRequired("type")
	_ = cmd.MarkFlagRequired("crn")
	_ = cmd.MarkFlagRequired("reason")
	_ = cmd.MarkFlagRequired("comment")
	return cmd
}

func newCmdOverridesDelete(f *factory.Factory) *cobra.Command {
	var ids []string

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "delete",
		Short:       "Delete rule overrides",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Policies: Write"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "delete " + cmdutil.Count(len(ids), "rule override", "rule overrides"), Fields: []cmdutil.PlanField{cmdutil.IDsField(ids)}})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			if err := policies.DeleteOverrides(cmd.Context(), client, ids); err != nil {
				return err
			}

			fmt.Fprintf(f.IOStreams.Out, "Deleted %d rule override(s)\n", len(ids))
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddIDsFlag(cmd, &ids, true)
	return cmd
}
