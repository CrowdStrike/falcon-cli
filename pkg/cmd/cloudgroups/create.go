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

func NewCmdCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		name         string
		description  string
		environment  string
		businessUnit string
	}{}
	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a cloud group",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudGroupsWrite),
		Long:        templates.LongDesc(`Create a new Falcon Cloud Security asset group.`),
		Example: templates.Examples(`
            # Create a cloud group
            falcon cloud-groups create --name "Production" --description "Production assets"
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "create a cloud group", Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			ids, err := groups.Create(cmd.Context(), falconClient, groups.CreateParams{
				Name:         opts.name,
				Description:  opts.description,
				Environment:  opts.environment,
				BusinessUnit: opts.businessUnit,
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
	cmd.Flags().StringVar(&opts.name, "name", "", "Group name")
	cmd.Flags().StringVar(&opts.description, "description", "", "Group description")
	cmdutil.StringChoiceVar(cmd, &opts.environment, "environment", "", "Environment", groups.Environments)
	cmd.Flags().StringVar(&opts.businessUnit, "business-unit", "", "Business unit label")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}
