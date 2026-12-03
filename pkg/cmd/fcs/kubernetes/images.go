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

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client/container_images"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

var imageTableDef = &output.TableDefinition{
	Headers: []string{"DIGEST", "REGISTRY", "REPOSITORY", "TAG", "CREATED"},
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ModelsAPICustomerAndImage)
		if !ok {
			return nil
		}
		created := ""
		if r.CreatedAt != nil {
			created = *r.CreatedAt
		}
		return []string{strp(r.Digest), strp(r.Registry), strp(r.Repository), strp(r.Tag), created}
	},
}

func NewCmdImages(f *factory.Factory) *cobra.Command {
	opts := struct {
		filter string
		limit  int64
		offset int64
		all    bool
		out    string
		Table  cmdutil.TableFormattingOptions
		Client cmdutil.ClientFilterOptions
	}{limit: 25}

	cmd := &cobra.Command{
		Use:   "images",
		Short: "List container images",
		Long:  templates.LongDesc(`List container images assessed by Falcon.`),
		Example: templates.Examples(`
            # List container images
            falcon fcs kubernetes images

            # Filter by registry
            falcon fcs kubernetes images --filter "registry:'my-registry'"

            # Fetch every image in a registry
            falcon fcs kubernetes images --all --filter "registry:'my-registry'"
        `),
		RunE: func(cmd *cobra.Command, args []string) error {
			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			req := cmdutil.PageRequest{Offset: opts.offset, Limit: opts.limit, MaxLimit: 100, MaxOffset: containerMaxOffset, All: opts.all}
			images, err := cmdutil.PageOffset(cmd.Context(), req, func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPICustomerAndImage, int64, error) {
				p := container_images.NewCombinedImageDetailParams().WithContext(ctx)
				p.Filter = cmdutil.StringPtr(opts.filter)
				p.Limit = &limit
				if offset > 0 {
					p.Offset = &offset
				}
				resp, err := falconClient.ContainerImages.CombinedImageDetail(p)
				if err != nil || resp.Payload == nil {
					return nil, 0, err
				}
				return resp.Payload.Resources, cmdutil.MetaTotal(resp.Payload.Meta), nil
			})
			if err = cmdutil.WarnIfTruncated(f.IOStreams.ErrOut, err); err != nil {
				return cmdutil.HandleAPIError(err, "CombinedImageDetail")
			}

			resources := output.FilterAndSort(images, imageTableDef, opts.Client.ToFilterOptions())
			tableOpts := opts.Table.ToOutputTableOptions()
			printer := output.NewPrinter(output.Format(opts.out), imageTableDef, tableOpts)
			return printer.Print(f.IOStreams.Out, resources)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.filter)
	cmdutil.AddPaginationFlags(cmd, &opts.limit, &opts.offset, 25)
	cmdutil.AddAllFlag(cmd, &opts.all, &opts.limit)
	cmdutil.AddOutputFlag(cmd, &opts.out)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)
	return cmd
}
