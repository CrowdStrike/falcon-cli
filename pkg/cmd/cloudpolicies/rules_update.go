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
	var updateOut string

	cmd := &cobra.Command{
		Use:         "update <uuid>",
		Short:       "Update a policy rule",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long: templates.LongDesc(`
			Update an existing Falcon Cloud Security policy rule. Only the
			flags you set are changed.

			--severity takes the API's number: 0 is critical, 1 high, 2
			medium and 3 informational.`),
		Example: templates.Examples(`
			# Make a rule high severity
			falcon cloud-policies rules update <uuid> --severity 1

			# Update a rule's name and description
			falcon cloud-policies rules update <uuid> --name "Updated Name" --description "New desc"
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.id = args[0]
			if cmd.Flags().Changed("severity") && (opts.severity < 0 || opts.severity > 3) {
				return cmdutil.FlagErrorf("invalid --severity %d: use 0 (critical), 1 (high), 2 (medium) or 3 (informational)", opts.severity)
			}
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

			if len(rules) == 0 {
				return nil
			}
			return cmdutil.PrintRecord(f.IOStreams.Out, updateOut, rules[0], deref(rules[0].UUID))
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &updateOut)
	cmd.Flags().StringVar(&opts.name, "name", "", "New rule name")
	cmd.Flags().StringVar(&opts.description, "description", "", "New rule description")
	cmd.Flags().Int64Var(&opts.severity, "severity", 0, "New severity: 0 (critical), 1 (high), 2 (medium) or 3 (informational)")
	return cmd
}
