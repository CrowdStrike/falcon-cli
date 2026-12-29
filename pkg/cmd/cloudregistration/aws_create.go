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
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/registration"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdAWSCreate represents the cloud-registration aws create command.
func NewCmdAWSCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		accountID   string
		accountType string
	}{}
	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Register an AWS account",
		Annotations: cmdutil.Annotations(falcon.ScopeAWSRegistrationWrite),
		Long:        templates.LongDesc(`Register a new AWS account with Falcon Cloud Security.`),
		Example: templates.Examples(`
            # Register an AWS account
            falcon cloud-registration aws create --account-id 123456789012

            # Register an organization management account
            falcon cloud-registration aws create --account-id 123456789012 --account-type organization
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "register AWS account " + opts.accountID, Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			accounts, err := registration.CreateAWSAccount(cmd.Context(), client, registration.AWSCreateParams{
				AccountID:   opts.accountID,
				AccountType: opts.accountType,
			})
			if err != nil {
				return err
			}

			if len(accounts) == 0 {
				return nil
			}
			return cmdutil.PrintCreated(f.IOStreams.Out, createOut, accounts[0], accounts[0].AccountID)
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &createOut)
	cmd.Flags().StringVar(&opts.accountID, "account-id", "", "AWS account ID")
	cmdutil.StringChoiceVar(cmd, &opts.accountType, "account-type", "commercial", "Account type", registration.AWSAccountTypes)
	_ = cmd.MarkFlagRequired("account-id")
	return cmd
}
