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

package users

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type getOptions struct {
	Factory *factory.Factory

	Users  []string
	Output string
	Table  cmdutil.TableFormattingOptions
}

// NewCmdGet represents the users get command.
func NewCmdGet(f *factory.Factory) *cobra.Command {
	opts := &getOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "get <uuid|email>... | -",
		Short:       "Get users by UUID or email",
		Annotations: cmdutil.Annotations(falcon.ScopeUserManagementRead),
		Long: templates.LongDesc(`
			Get one or more users by UUID or login email address. Give them as
			arguments, or give "-" to read them from stdin, one per line. If any
			of them matches no user, the command prints nothing and fails.`),
		Example: templates.Examples(`
			# Get a user by email
			falcon users get jdoe@example.com

			# Get several users as JSON
			falcon users get jdoe@example.com 0d3e5f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6 --output json
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			users, err := cmdutil.ReadIDs(args, f.IOStreams.In, "user UUIDs or emails")
			if err != nil {
				return err
			}
			opts.Users = users
			return runGet(cmd.Context(), opts)
		},
	}

	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, userTableDef.Headers)
	return cmd
}

func runGet(ctx context.Context, opts *getOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	found, err := users.Lookup(ctx, client, opts.Users)
	if err != nil {
		return err
	}

	printer := output.NewPrinter(output.Format(opts.Output), userTableDef, opts.Table.ToOutputTableOptions())
	return printer.Print(opts.Factory.IOStreams.Out, found)
}
