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

package registration

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_aws_registration"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type awsListOptions struct {
	Factory *factory.Factory

	Limit  int64
	Offset int64
	All    bool
	Output string
	Table  cmdutil.TableFormattingOptions
}

// NewCmdAWSList represents the fcs registration aws list command.
func NewCmdAWSList(f *factory.Factory) *cobra.Command {
	opts := &awsListOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List registered AWS accounts",
		Long:  templates.LongDesc(`List all AWS accounts registered with Falcon Cloud Security.`),
		Example: templates.Examples(`
            # List all AWS accounts
            falcon fcs registration aws list

            # Output as JSON
            falcon fcs registration aws list --output json

            # Fetch every registered account
            falcon fcs registration aws list --all
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAWSList(cmd.Context(), opts)
		},
	}

	cmdutil.AddPaginationFlags(cmd, &opts.Limit, &opts.Offset, 100)
	cmdutil.AddAllFlag(cmd, &opts.All, &opts.Limit)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)

	return cmd
}

func runAWSList(ctx context.Context, opts *awsListOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	req := cmdutil.PageRequest{Offset: opts.Offset, Limit: opts.Limit, MaxLimit: 500, All: opts.All}
	ids, err := cmdutil.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		p := cloud_aws_registration.NewCloudRegistrationAwsQueryAccountsParams().WithContext(ctx)
		p.Limit = &limit
		p.Offset = &offset
		resp, _, err := client.CloudAwsRegistration.CloudRegistrationAwsQueryAccounts(p)
		if err != nil || resp == nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, cmdutil.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return cmdutil.HandleAPIError(err, "query AWS accounts")
	}

	if len(ids) == 0 {
		printer := output.NewPrinter(output.Format(opts.Output), awsAccountTableDef)
		return printer.Print(opts.Factory.IOStreams.Out, nil)
	}

	// Get full account details
	resources, err := cmdutil.FetchBatched(ctx, ids, cmdutil.BatchOptions{Size: cmdutil.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.DomainCloudAWSAccountV1, error) {
		p := cloud_aws_registration.NewCloudRegistrationAwsGetAccountsParams().WithContext(ctx)
		p.Ids = batch
		resp, _, err := client.CloudAwsRegistration.CloudRegistrationAwsGetAccounts(p)
		if err != nil || resp == nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return cmdutil.HandleAPIError(err, "get AWS accounts")
	}

	tableOpts := opts.Table.ToOutputTableOptions()
	printer := output.NewPrinter(output.Format(opts.Output), awsAccountTableDef, tableOpts)
	return printer.Print(opts.Factory.IOStreams.Out, resources)
}
