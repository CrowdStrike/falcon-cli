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

package cloudregistration

import (
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/registration"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdAWSDelete represents the cloud-registration aws delete command.
func NewCmdAWSDelete(f *factory.Factory) *cobra.Command {
	var ids []string
	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "delete",
		Short:       "Delete AWS account registrations",
		Annotations: cmdutil.Annotations(falcon.ScopeAWSRegistrationWrite),
		Long:        templates.LongDesc(`Delete one or more AWS account registrations from Falcon Cloud Security.`),
		Example: templates.Examples(`
            # Delete an AWS account registration
            falcon cloud-registration aws delete --ids 123456789012
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "delete " + cmdutil.Count(len(ids), "AWS account registration", "AWS account registrations"), Fields: []cmdutil.PlanField{cmdutil.IDsField(ids)}})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			if err := registration.DeleteAWSAccounts(cmd.Context(), client, ids); err != nil {
				return err
			}

			fmt.Fprintf(f.IOStreams.Out, "Deleted %d AWS account registration(s)\n", len(ids))
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddIDsFlag(cmd, &ids, true)
	return cmd
}
