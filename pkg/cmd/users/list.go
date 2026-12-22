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

// maxListLimit is the largest page size the users query endpoint accepts.
type listOptions struct {
	Factory *factory.Factory

	Filter string
	Limit  int64
	Offset int64
	Sort   string
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdList represents the users list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List users",
		Annotations: cmdutil.Annotations(falcon.ScopeUserManagementRead),
		Long: templates.LongDesc(`
			List users in the Falcon customer account.

			Supported --filter fields: first_name, last_name, name, uid (login email),
			uuid, status, cid, factors, has_temporary_roles.`),
		Example: templates.Examples(`
			# List users
			falcon users list

			# Find users by last name
			falcon users list --filter "last_name:'Doe'"

			# Sort by login email, descending
			falcon users list --sort "uid|desc"
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd.Context(), opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddPaginationFlags(cmd, &opts.Limit, &opts.Offset, 100)
	cmd.Flags().StringVar(&opts.Sort, "sort", "", "Sort expression (e.g. \"uid|asc\")")
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)

	return cmd
}

func runList(ctx context.Context, opts *listOptions) error {
	if opts.Limit < 1 || opts.Limit > users.MaxListLimit {
		return cmdutil.FlagErrorf("--limit must be between 1 and %d, got %d", users.MaxListLimit, opts.Limit)
	}

	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	list, err := users.List(ctx, client, users.ListParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Limit,
		Offset: opts.Offset,
	})
	if err != nil {
		return err
	}

	list = output.FilterAndSort(list, userTableDef, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), userTableDef, opts.Table.ToOutputTableOptions())
	return printer.Print(opts.Factory.IOStreams.Out, list)
}
