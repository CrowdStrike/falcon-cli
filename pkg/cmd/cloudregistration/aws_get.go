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
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdAWSGet represents the cloud-registration aws get command.
func NewCmdAWSGet(f *factory.Factory) *cobra.Command {
	return cmdutil.NewGetCmd(f, cmdutil.GetCmd[*models.DomainCloudAWSAccountV1]{
		Arg:         "account-id",
		Noun:        "AWS account",
		IDs:         "AWS account IDs",
		Short:       "Get AWS accounts by ID",
		Annotations: cmdutil.Annotations(falcon.ScopeAWSRegistrationRead),
		Long:        `Get one or more registered AWS accounts by their account IDs.`,
		Example: templates.Examples(`
			# Get an AWS account
			falcon cloud-registration aws get 123456789012

			# Get every registered AWS account, as JSON
			falcon cloud-registration aws list --all --columns account_id --no-headers |
			  falcon cloud-registration aws get - --output json
		`),
		Table: awsAccountTableDef,
		Get:   registration.GetAWSAccounts,
		ID:    func(a *models.DomainCloudAWSAccountV1) string { return a.AccountID },
	})
}
