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
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/kubernetes"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

var detectionTableDef = &output.TableDefinition{
	Headers: []string{"NAME", "SEVERITY", "TYPE", "IMAGES", "CONTAINERS", "LAST_DETECTED", "DETECTION_ID"},
	ID:      "DETECTION_ID",
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ModelsAPICombinedDetections)
		if !ok || r == nil {
			return nil
		}
		return []string{
			deref(r.DetectionName),
			deref(r.DetectionSeverity),
			deref(r.DetectionType),
			fmtInt64(r.ImagesImpacted),
			fmtInt64(r.ContainersImpacted),
			cmdutil.FormatDateString(r.LastDetected),
			deref(r.DetectionID),
		}
	},
}

// NewCmdDetections represents the kubernetes detections command.
func NewCmdDetections(f *factory.Factory) *cobra.Command {
	opts := &listOptions{}

	cmd := &cobra.Command{
		Use:         "list",
		Annotations: cmdutil.Annotations(falcon.ScopeContainerImageRead),
		Short:       "List container detections",
		Long: templates.LongDesc(`
			List container security detections with optional FQL filtering.

			--limit is the number of detections to return (30 by default; set
			page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself. This API does not report
			how many detections match, so there is no note on how many more
			there are.

			The API can read only the first 10,000 matches. When --all or a
			--limit above 10,000 gets there, the command prints the first
			10,000 and then fails, because more may match. Narrow --filter to
			see the rest.`),
		Example: templates.Examples(`
            # The newest detections (30 by default; set page_size in the config to change it)
            falcon kubernetes detections list --sort last_detected.desc

            # Filter by severity
            falcon kubernetes detections list --filter "severity:'critical'"

            # Filter by detection type
            falcon kubernetes detections list --filter "detection_type:'malware'"

            # Every critical detection
            falcon kubernetes detections list --all --filter "severity:'critical'"
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, f, opts, detectionTableDef, "detections", kubernetes.MaxDetectionPage,
				func(ctx context.Context, c *client.CrowdStrikeAPISpecification, p kubernetes.ListParams, onPage kubernetes.OnPage) ([]*models.ModelsAPICombinedDetections, int64, error) {
					return kubernetes.ListDetections(ctx, c, kubernetes.DetectionsListParams{ListParams: p, Sort: opts.Sort}, onPage)
				})
		},
	}
	addListFlags(cmd, opts, detectionTableDef)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	return cmd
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
