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

package cloudassets

import (
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/assets"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type listOptions struct {
	Factory *factory.Factory

	Filter string
	Sort   string
	Paging cmdutil.ListPaging
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdList represents the cloud-assets list command.
func NewCmdList(f *factory.Factory) *cobra.Command {
	opts := &listOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List cloud assets",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudAssetsRead),
		Long: templates.LongDesc(`
            List CSPM cloud assets across your cloud accounts.

            --limit is the number of assets to return (30 by default; set
            page_size in the config to change it), and --all returns every
            match. The CLI fetches the pages itself and stops as soon as it has
            enough, so there is no page token to pass between calls. When more
            assets match and stdout is a terminal or AI_AGENT is set, a
            note on stderr says how many.

            A walk of more than 10,000 assets prints a warning on stderr and
            goes on; press Ctrl-C to stop it.`),
		Example: templates.Examples(`
            # The first cloud assets (30 by default; set page_size in the config to change it)
            falcon cloud-assets list

            # The first 500 AWS assets
            falcon cloud-assets list --filter "cloud_provider:'aws'" --limit 500

            # Show only specific columns
            falcon cloud-assets list --columns name,type,provider,region

            # Client-side grep and sort
            falcon cloud-assets list --grep kubernetes --sort-by region

            # JSON output for jq
            falcon cloud-assets list --output jsonl | jq '.resource_type'

            # Every AWS asset, then grep and sort across all of them
            falcon cloud-assets list --all --filter "cloud_provider:'aws'" --grep kubernetes --sort-by region
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, assetTableDef.Headers)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, assetTableDef.Headers)

	return cmd
}

func runList(cmd *cobra.Command, opts *listOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	ios := opts.Factory.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, assets.MaxQueryPage, "assets")
	res, err := assets.List(cmd.Context(), client, assets.ListParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	// This endpoint has no depth window, so ErrIncomplete does not happen
	// now; the check keeps the command right if one is added.
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	resources := output.FilterAndSort(res.Resources, assetTableDef, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), assetTableDef, opts.Table.ToOutputTableOptions())
	if err := printer.Print(ios.Out, resources); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(res.Resources), res.Total, 0, "assets")
	}
	return nil
}

var assetTableDef = &output.TableDefinition{
	Headers: []string{"ID", "NAME", "TYPE", "PROVIDER", "REGION", "ACCOUNT"},
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ResourcesCloudResource)
		if !ok || r == nil {
			return []string{"", "", "", "", "", ""}
		}
		return []string{
			r.ID,
			r.ResourceName,
			r.ResourceType,
			r.CloudProvider,
			r.Region,
			r.AccountID,
		}
	},
}
