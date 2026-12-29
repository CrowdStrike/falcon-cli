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

package kubernetes

import (
	"context"
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/kubernetes"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// pagingHelp is the paging part of the long help of every list command in
// this group. %[1]s is the noun, e.g. "clusters".
const pagingHelp = `
			--limit is the number of %[1]s to return (30 by default; set
			page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself. When more %[1]s match and
			stdout is a terminal or AI_AGENT is set, a note on stderr says
			how many.

			The API can read only the first 10,000 matches: when more match,
			--all and a --limit above 10,000 fail before they print anything.
			Narrow --filter to see the rest.`

// NewKubernetesCmd represents the kubernetes command group.
func NewKubernetesCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "kubernetes",
		Annotations: cmdutil.Annotations(falcon.ScopeContainerImageRead),
		Short:       "Manage Kubernetes security resources",
		Long:        templates.LongDesc(`Query Kubernetes containers, clusters, and images protected by Falcon.`),
		Example: templates.Examples(`
            # List running containers
            falcon kubernetes containers list

            # List clusters
            falcon kubernetes clusters list
        `),
	}

	cmd.AddCommand(
		newResourceGroup("containers", "Query Kubernetes containers", NewCmdContainers(f)),
		newResourceGroup("clusters", "Query Kubernetes clusters", NewCmdClusters(f)),
		newResourceGroup("images", "Query container images", NewCmdImages(f)),
		newResourceGroup("detections", "Query container detections", NewCmdDetections(f)),
	)
	return cmd
}

// newResourceGroup returns the command group for one resource, such as
// "kubernetes clusters", with its commands. The group needs the scopes its
// commands need.
func newResourceGroup(name, short string, cmds ...*cobra.Command) *cobra.Command {
	group := &cobra.Command{
		Use:         name,
		Short:       short,
		Annotations: cmdutil.Annotations(falcon.ScopeContainerImageRead),
	}
	group.AddCommand(cmds...)
	return group
}

// listOptions are the flags of the list commands in this group.
type listOptions struct {
	Filter string
	// Sort is used only by detections.
	Sort   string
	Paging cmdutil.ListPaging
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// addListFlags adds the flags in opts to cmd, for table.
func addListFlags(cmd *cobra.Command, opts *listOptions, table *output.TableDefinition) {
	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, table)
}

// runList fetches the results with list, prints them, and on a terminal
// prints the hint when more match. list returns the results with the number
// of matches, or 0 when that is unknown. noun is plural, e.g. "clusters",
// and maxPage the largest page the endpoint returns.
func runList[T any](cmd *cobra.Command, f *factory.Factory, opts *listOptions, def *output.TableDefinition, noun string, maxPage int64,
	list func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams, onPage kubernetes.OnPage) ([]T, int64, error),
) error {
	client, err := f.FalconClient()
	if err != nil {
		return err
	}
	ios := f.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, maxPage, noun)
	items, total, err := list(cmd.Context(), client, kubernetes.ListParams{
		Filter: opts.Filter,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	// ErrIncomplete means the walk got to the window only after the first
	// page: print what it got, then fail.
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	shown := output.FilterAndSort(items, def, opts.Client.ToFilterOptions())
	if err := output.NewPrinter(output.Format(opts.Output), def, opts.Table.ToOutputTableOptions()).Print(ios.Out, shown); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(items), total, kubernetes.MaxDepth, noun)
	}
	return nil
}

func strp(p *string) string { return falcon.Deref(p) }
