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
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdRulesCreate represents the cloud-policies rules create command.
func NewCmdRulesCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		name        string
		description string
		severity    int64
		provider    string
		domain      string
		subdomain   string
		logic       string
	}{}
	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a policy rule",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long:        templates.LongDesc(`Create a new Falcon Cloud Security policy rule.`),
		Example: templates.Examples(`
            # Create a custom rule
            falcon cloud-policies rules create --name "My Custom Rule" --description "Checks for X" --provider AWS --domain CSPM --logic "resource.public == true"
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "create policy rule " + strconv.Quote(opts.name), Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			rules, err := policies.CreateRule(cmd.Context(), client, policies.CreateRuleParams{
				Name:        opts.name,
				Description: opts.description,
				Provider:    opts.provider,
				Domain:      opts.domain,
				Logic:       opts.logic,
			})
			if err != nil {
				return err
			}

			if len(rules) == 0 {
				return nil
			}
			return cmdutil.PrintCreated(f.IOStreams.Out, createOut, rules[0], deref(rules[0].UUID))
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &createOut)
	cmd.Flags().StringVar(&opts.name, "name", "", "Rule name")
	cmd.Flags().StringVar(&opts.description, "description", "", "Rule description")
	cmdutil.StringChoiceVar(cmd, &opts.provider, "provider", "", "Cloud provider", policies.Providers)
	cmdutil.StringChoiceVar(cmd, &opts.domain, "domain", "CSPM", "Rule domain", policies.Domains)
	cmd.Flags().StringVar(&opts.logic, "logic", "", "Rule logic expression")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("description")
	_ = cmd.MarkFlagRequired("provider")
	return cmd
}
