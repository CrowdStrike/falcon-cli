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

// NewCmdAWSUpdate represents the cloud-registration aws update command.
func NewCmdAWSUpdate(f *factory.Factory) *cobra.Command {
	opts := struct {
		accountID string
	}{}
	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "update <account-id>",
		Short:       "Update an AWS account registration",
		Annotations: cmdutil.Annotations(falcon.ScopeAWSRegistrationWrite),
		Long:        templates.LongDesc(`Update an existing AWS account registration with Falcon Cloud Security.`),
		Example: templates.Examples(`
			# Update an AWS account registration
			falcon cloud-registration aws update 123456789012
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.accountID = args[0]
			fields := append([]cmdutil.PlanField{{Name: "account-id", Value: opts.accountID}}, cmdutil.FlagFields(cmd, false)...)
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "update AWS account registration " + opts.accountID, Fields: fields})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			accounts, err := registration.UpdateAWSAccount(cmd.Context(), client, registration.AWSUpdateParams{
				AccountID: opts.accountID,
			})
			if err != nil {
				return err
			}

			if len(accounts) > 0 {
				acct := accounts[0]
				fmt.Fprintf(f.IOStreams.Out, "Updated AWS account: %s\n", acct.AccountID)
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	return cmd
}
