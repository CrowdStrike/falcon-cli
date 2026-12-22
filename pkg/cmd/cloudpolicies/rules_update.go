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
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdRulesUpdate represents the cloud-policies rules update command.
func NewCmdRulesUpdate(f *factory.Factory) *cobra.Command {
	opts := struct {
		id          string
		name        string
		description string
		severity    int64
	}{}
	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "update",
		Short:       "Update a policy rule",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long:        templates.LongDesc(`Update an existing Falcon Cloud Security policy rule.`),
		Example: templates.Examples(`
            # Update a rule's severity
            falcon cloud-policies rules update --id <uuid> --severity 4

            # Update a rule's name and description
            falcon cloud-policies rules update --id <uuid> --name "Updated Name" --description "New desc"
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "update policy rule " + opts.id, Fields: cmdutil.FlagFields(cmd, true)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			p := policies.UpdateRuleParams{ID: opts.id}
			if cmd.Flags().Changed("name") {
				p.Name = &opts.name
			}
			if cmd.Flags().Changed("description") {
				p.Description = &opts.description
			}
			if cmd.Flags().Changed("severity") {
				p.Severity = &opts.severity
			}

			rules, err := policies.UpdateRule(cmd.Context(), client, p)
			if err != nil {
				return err
			}

			if len(rules) > 0 {
				rule := rules[0]
				fmt.Fprintf(f.IOStreams.Out, "Updated rule: %s (%s)\n", deref(rule.Name), deref(rule.UUID))
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&opts.id, "id", "", "Rule UUID to update (required)")
	cmd.Flags().StringVar(&opts.name, "name", "", "New rule name")
	cmd.Flags().StringVar(&opts.description, "description", "", "New rule description")
	cmd.Flags().Int64Var(&opts.severity, "severity", 0, "New severity level (1=Informational, 2=Medium, 3=High, 4=Critical)")
	_ = cmd.MarkFlagRequired("id")
	return cmd
}
