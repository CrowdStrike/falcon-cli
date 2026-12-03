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
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client/container_detections"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// containerMaxOffset is the deepest offset+limit the container security
// combined endpoints accept.
const containerMaxOffset = 10000

// NewCmdDetections represents the fcs kubernetes detections command.
func NewCmdDetections(f *factory.Factory) *cobra.Command {
	opts := &detectionsListOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "detections",
		Short: "List container detections",
		Long:  templates.LongDesc(`List container security detections with optional FQL filtering.`),
		Example: templates.Examples(`
            # List all container detections
            falcon fcs kubernetes detections

            # Filter by severity
            falcon fcs kubernetes detections --filter "severity:'critical'"

            # Filter by detection type
            falcon fcs kubernetes detections --filter "detection_type:'malware'"

            # Fetch every critical detection
            falcon fcs kubernetes detections --all --filter "severity:'critical'"
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDetectionsList(cmd.Context(), opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddPaginationFlags(cmd, &opts.Limit, &opts.Offset, 100)
	cmdutil.AddAllFlag(cmd, &opts.All, &opts.Limit)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)

	return cmd
}

type detectionsListOptions struct {
	Factory *factory.Factory

	Filter string
	Limit  int64
	Offset int64
	All    bool
	Sort   string
	Output string
	Table  cmdutil.TableFormattingOptions
}

func runDetectionsList(ctx context.Context, opts *detectionsListOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	req := cmdutil.PageRequest{Offset: opts.Offset, Limit: opts.Limit, MaxLimit: 100, MaxOffset: containerMaxOffset, All: opts.All}
	resources, err := cmdutil.PageOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]*models.ModelsAPICombinedDetections, int64, error) {
		p := container_detections.NewReadCombinedDetectionsParams().WithContext(ctx)
		p.Limit = &limit
		p.Offset = &offset
		p.Filter = cmdutil.StringPtr(opts.Filter)
		p.Sort = cmdutil.StringPtr(opts.Sort)
		resp, err := client.ContainerDetections.ReadCombinedDetections(p)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		return resp.Payload.Resources, cmdutil.MetaTotal(resp.Payload.Meta), nil
	})
	if err = cmdutil.WarnIfTruncated(opts.Factory.IOStreams.ErrOut, err); err != nil {
		return cmdutil.HandleAPIError(err, "list container detections")
	}

	def := &output.TableDefinition{
		Headers: []string{"ID", "NAME", "SEVERITY", "TYPE", "IMAGES", "CONTAINERS", "LAST_DETECTED"},
		RowFunc: func(item any) []string {
			r, ok := item.(*models.ModelsAPICombinedDetections)
			if !ok || r == nil {
				return nil
			}

			return []string{
				deref(r.DetectionID),
				deref(r.DetectionName),
				deref(r.DetectionSeverity),
				deref(r.DetectionType),
				fmtInt64(r.ImagesImpacted),
				fmtInt64(r.ContainersImpacted),
				deref(r.LastDetected),
			}
		},
	}

	tableOpts := opts.Table.ToOutputTableOptions()
	printer := output.NewPrinter(output.Format(opts.Output), def, tableOpts)
	return printer.Print(opts.Factory.IOStreams.Out, resources)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func fmtInt64(v *int64) string {
	if v == nil {
		return "0"
	}
	return fmt.Sprintf("%d", *v)
}
