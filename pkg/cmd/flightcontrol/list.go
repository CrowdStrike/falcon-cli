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

package flightcontrol

import (
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/mssp"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type listOptions struct {
	Factory *factory.Factory

	Paging cmdutil.ListPaging
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdList represents the flight-control list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List the child CIDs visible to this API client",
		Annotations: cmdutil.Annotations(falcon.ScopeFlightControlRead),
		Long: templates.LongDesc(`
			List the Flight Control child CIDs that the parent-CID API client
			can access, in the order the API returns them. Use a CID from this
			list with --member-cid (or FALCON_MEMBER_CID) to run other
			commands against that child.

			--limit is the number of child CIDs to return (30 by default; set
			page_size in the config to change it), and --all returns every
			one. The CLI fetches the pages itself and stops as soon as it has
			enough, so there is no offset to pass between calls. When more
			child CIDs exist and stdout is a terminal or AI_AGENT is set, a
			note on stderr says how many. A walk of more than 10,000 child
			CIDs prints a warning on stderr and goes on; press Ctrl-C to stop
			it.

			Use --sort-by to order the results by a column, such as name or
			status. It sorts only the results returned, so use it with --all
			to sort every child CID.`),
		Example: templates.Examples(`
			# List child CIDs
			falcon flight-control list

			# Find a child by name among all of them
			falcon flight-control list --all --grep acme

			# Every child CID, sorted by name
			falcon flight-control list --all --sort-by name

			# Only the CIDs, for scripts
			falcon flight-control list --all --columns cid --no-headers
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, tableDef.Headers)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, tableDef.Headers)

	return cmd
}

func runList(cmd *cobra.Command, opts *listOptions) error {
	client, err := opts.Factory.ParentFalconClient()
	if err != nil {
		return err
	}

	ios := opts.Factory.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, mssp.MaxListPage, "child CIDs")
	list, total, err := mssp.ListChildren(cmd.Context(), client, mssp.ListParams{
		Limit: opts.Paging.Limit,
		All:   opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	// This endpoint has no depth window, so ErrIncomplete does not happen
	// now; the check keeps the command right if one is added.
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	shown := output.FilterAndSort(list, tableDef, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), tableDef, opts.Table.ToOutputTableOptions())
	if perr := printer.Print(ios.Out, shown); perr != nil {
		return perr
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(list), total, 0, "child CIDs")
	}
	return nil
}
