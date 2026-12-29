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

package cloudgroups

import (
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/groups"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

func NewCmdUpdate(f *factory.Factory) *cobra.Command {
	opts := struct {
		id           string
		name         string
		description  string
		environment  string
		businessUnit string
	}{}
	var write cmdutil.WriteOptions
	var updateOut string

	cmd := &cobra.Command{
		Use:         "update <id>",
		Short:       "Update a cloud group",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudGroupsWrite),
		Long: templates.LongDesc(`
			Update an existing Falcon Cloud Security asset group. Only the
			flags you set are changed. Give a flag an empty value, such as
			--description "", to clear the field.`),
		Example: templates.Examples(`
            # Update a cloud group name
            falcon cloud-groups update <id> --name "New Name"
        `),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.id = args[0]
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "update cloud group " + opts.id, Fields: cmdutil.FlagFields(cmd, true)})
			if err != nil || !proceed {
				return err
			}

			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			p := groups.UpdateParams{ID: opts.id, Name: opts.name}
			if cmd.Flags().Changed("description") {
				p.Description = &opts.description
			}
			if cmd.Flags().Changed("environment") {
				p.Environment = &opts.environment
			}
			if cmd.Flags().Changed("business-unit") {
				p.BusinessUnit = &opts.businessUnit
			}
			ids, err := groups.Update(cmd.Context(), falconClient, p)
			if err != nil {
				return err
			}

			if len(ids) == 0 {
				return nil
			}
			return cmdutil.PrintRecord(f.IOStreams.Out, updateOut, map[string]string{"id": ids[0]}, ids[0])
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &updateOut)
	cmd.Flags().StringVar(&opts.name, "name", "", "New name")
	cmd.Flags().StringVar(&opts.description, "description", "", "New description")
	// The update enum also allows "", which clears the environment.
	cmdutil.StringChoiceVar(cmd, &opts.environment, "environment", "", "New environment", append([]string{""}, groups.Environments...))
	cmd.Flags().StringVar(&opts.businessUnit, "business-unit", "", "New business unit")
	return cmd
}
