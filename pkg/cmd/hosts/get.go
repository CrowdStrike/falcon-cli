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

package hosts

import (
	"context"
	"errors"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type getOptions struct {
	Factory *factory.Factory

	IDs    []string
	Output string
	Table  cmdutil.TableFormattingOptions
}

// NewCmdGet represents the hosts get command.
func NewCmdGet(f *factory.Factory) *cobra.Command {
	opts := &getOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "get <device-id>...",
		Short:       "Describe hosts by device ID",
		Annotations: cmdutil.Annotations(falcon.ScopeHostsRead),
		Long: templates.LongDesc(`
            Get details for one or more hosts by device ID.

            The command prints the hosts it found. If any device ID matched no
            host, it then fails and names those IDs.`),
		Example: templates.Examples(`
            # Describe a host
            falcon hosts get 4f1a7c2e9b3d4e5f8a6b0c1d2e3f4a5b

            # Describe several hosts and emit full records as JSON
            falcon hosts get <device-id> <device-id> --output json
        `),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.IDs = args
			return runGet(cmd.Context(), opts)
		},
	}

	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, hostTableDef.Headers)

	return cmd
}

func runGet(ctx context.Context, opts *getOptions) error {
	ids := normalizeIDs(opts.IDs)
	if len(ids) == 0 {
		return errors.New("at least one non-empty device ID is required")
	}

	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	devices, err := hosts.Get(ctx, client, ids)
	if err != nil {
		return err
	}

	printer := output.NewPrinter(output.Format(opts.Output), hostTableDef, opts.Table.ToOutputTableOptions())
	if err := printer.Print(opts.Factory.IOStreams.Out, devices); err != nil {
		return err
	}

	return cmdutil.NotFound(missingIDs(ids, devices), len(ids), "host")
}

// normalizeIDs trims whitespace, drops empty entries, and removes duplicates
// while preserving the caller's order.
func normalizeIDs(ids []string) []string {
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// missingIDs returns the requested IDs that have no matching device record.
// Device IDs are hex strings, so the comparison ignores case.
func missingIDs(requested []string, devices []*models.DeviceapiDeviceSwagger) []string {
	found := make(map[string]struct{}, len(devices))
	for _, d := range devices {
		if d != nil && d.DeviceID != nil {
			found[strings.ToLower(*d.DeviceID)] = struct{}{}
		}
	}
	var missing []string
	for _, id := range requested {
		if _, ok := found[strings.ToLower(id)]; !ok {
			missing = append(missing, id)
		}
	}
	return missing
}
