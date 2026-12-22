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
	"fmt"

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

	cmd := &cobra.Command{
		Use:         "update",
		Short:       "Update a cloud group",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudGroupsWrite),
		Long:        templates.LongDesc(`Update an existing Falcon Cloud Security asset group.`),
		Example: templates.Examples(`
            # Update a cloud group name
            falcon cloud-groups update --id <id> --name "New Name"
        `),
		RunE: func(cmd *cobra.Command, args []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "update cloud group " + opts.id, Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			// Description, environment and business unit are always sent,
			// set or not; an empty name is omitted.
			ids, err := groups.Update(cmd.Context(), falconClient, groups.UpdateParams{
				ID:           opts.id,
				Name:         opts.name,
				Description:  &opts.description,
				Environment:  &opts.environment,
				BusinessUnit: &opts.businessUnit,
			})
			if err != nil {
				return err
			}

			if len(ids) > 0 {
				fmt.Fprintf(f.IOStreams.Out, "Updated cloud group: %s\n", ids[0])
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&opts.id, "id", "", "Group ID to update")
	cmd.Flags().StringVar(&opts.name, "name", "", "New name")
	cmd.Flags().StringVar(&opts.description, "description", "", "New description")
	cmd.Flags().StringVar(&opts.environment, "environment", "", "New environment")
	cmd.Flags().StringVar(&opts.businessUnit, "business-unit", "", "New business unit")
	_ = cmd.MarkFlagRequired("id")
	return cmd
}
