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
	"context"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/mssp"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type getOptions struct {
	Factory *factory.Factory

	CIDs   []string
	Output string
	Table  cmdutil.TableFormattingOptions
}

// NewCmdGet represents the flight-control get command.
func NewCmdGet(f *factory.Factory) *cobra.Command {
	opts := &getOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "get <cid>... | -",
		Short:       "Describe child CIDs",
		Annotations: cmdutil.Annotations(falcon.ScopeFlightControlRead),
		Long: templates.LongDesc(`
			Describe one or more Flight Control child CIDs. Give the CIDs as
			arguments, or give "-" to read them from stdin, one per line. A CID
			may be pasted as the Falcon console shows it, in any case and with
			its checksum suffix.

			The command prints the child CIDs it found. If any CID is not a
			child this API client can access, it then fails and names those
			CIDs.
		`),
		Example: templates.Examples(`
			# Describe a child CID
			falcon flight-control get 0123456789abcdef0123456789abcdef

			# Describe several, as JSON
			falcon flight-control get <cid> <cid> --output json
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cids, err := readCIDs(args, f.IOStreams.In)
			if err != nil {
				return err
			}
			opts.CIDs = cids
			return runGet(cmd.Context(), opts)
		},
	}

	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, tableDef.Headers)

	return cmd
}

func runGet(ctx context.Context, opts *getOptions) error {
	client, err := opts.Factory.ParentFalconClient()
	if err != nil {
		return err
	}

	children, err := mssp.GetChildren(ctx, client, opts.CIDs)
	if err != nil {
		return err
	}

	printer := output.NewPrinter(output.Format(opts.Output), tableDef, opts.Table.ToOutputTableOptions())
	if err := printer.Print(opts.Factory.IOStreams.Out, children); err != nil {
		return err
	}
	return cmdutil.NotFound(missingCIDs(opts.CIDs, children), len(opts.CIDs), "child CID")
}

// missingCIDs returns the requested CIDs, already normalized, that are not
// in found, in order.
func missingCIDs(requested []string, found []*models.DomainChildLink) []string {
	have := make(map[string]bool, len(found))
	for _, c := range found {
		if c != nil {
			have[strings.ToLower(falcon.Deref(c.ChildCid))] = true
		}
	}
	var missing []string
	for _, cid := range requested {
		if !have[cid] {
			missing = append(missing, cid)
		}
	}
	return missing
}
