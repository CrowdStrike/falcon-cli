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

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

func NewCmdCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		name              string
		description       string
		domain            string
		subdomain         string
		scopeType         string
		suppressionReason string
		ruleSelectionType string
	}{}
	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a suppression rule",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long:        templates.LongDesc(`Create a new CSPM suppression rule.`),
		Example: templates.Examples(`
            # Create a suppression rule
            falcon suppression create --name "My Rule" --description "Suppress false positives"
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "create suppression rule " + strconv.Quote(opts.name), Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			ids, err := suppression.Create(cmd.Context(), falconClient, suppression.CreateParams{
				Name:              opts.name,
				Description:       opts.description,
				Domain:            opts.domain,
				Subdomain:         opts.subdomain,
				ScopeType:         opts.scopeType,
				SuppressionReason: opts.suppressionReason,
				RuleSelectionType: opts.ruleSelectionType,
			})
			if err != nil {
				return err
			}

			if len(ids) == 0 {
				return nil
			}
			return cmdutil.PrintCreated(f.IOStreams.Out, createOut, map[string]string{"id": ids[0]}, ids[0])
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &createOut)
	cmd.Flags().StringVar(&opts.name, "name", "", "Name of the suppression rule")
	cmd.Flags().StringVar(&opts.description, "description", "", "Description of the suppression rule")
	cmd.Flags().StringVar(&opts.domain, "domain", "CSPM", "Rule domain")
	cmd.Flags().StringVar(&opts.subdomain, "subdomain", "IOM", "Rule subdomain")
	cmdutil.StringChoiceVar(cmd, &opts.scopeType, "scope-type", "all_assets", "Scope type", suppression.ScopeTypes)
	cmdutil.StringChoiceVar(cmd, &opts.suppressionReason, "reason", "false-positive", "Suppression reason", suppression.Reasons)
	cmdutil.StringChoiceVar(cmd, &opts.ruleSelectionType, "rule-selection-type", "rule_selection_filter", "Rule selection type", suppression.RuleSelectionTypes)
	_ = cmd.MarkFlagRequired("name")
	return cmd
}
