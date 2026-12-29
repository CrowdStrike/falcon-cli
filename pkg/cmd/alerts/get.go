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

package alerts

import (
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdGet represents the alerts get command.
func NewCmdGet(f *factory.Factory) *cobra.Command {
	var out string
	var hidden bool
	var tableOpts cmdutil.TableFormattingOptions
	table := alertTable(columnsFor(nil))

	cmd := &cobra.Command{
		Use:         "get <composite-id>... | -",
		Short:       "Get alerts by composite ID",
		Annotations: cmdutil.Annotations(falcon.ScopeAlertsRead),
		Long: templates.LongDesc(`
			Get one or more alerts by composite ID. Give the IDs as arguments,
			or give "-" to read them from stdin, one per line.`),
		Example: templates.Examples(`
			# One alert, with every field
			falcon alerts get <composite-id> --output json
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := cmdutil.ReadIDs(args, f.IOStreams.In, "alert IDs")
			if err != nil {
				return err
			}
			client, err := f.FalconClient()
			if err != nil {
				return err
			}
			found, err := alerts.Get(cmd.Context(), client, ids, hidden)
			if err != nil {
				return err
			}
			if err := output.NewPrinter(output.Format(out), table, tableOpts.ToOutputTableOptions()).Print(f.IOStreams.Out, found); err != nil {
				return err
			}
			missing, unique := missingAlerts(ids, found)
			return cmdutil.NotFound(missing, unique, "alert")
		},
	}

	cmd.Flags().BoolVar(&hidden, "include-hidden", true, "Include alerts hidden from the Falcon console")
	cmdutil.AddOutputFlag(cmd, &out)
	cmdutil.AddTableFormattingFlags(cmd, &tableOpts, table)
	return cmd
}

// missingAlerts returns the IDs in ids, once each and in order, that no alert
// in found has as its composite ID, and the number of distinct IDs in ids.
func missingAlerts(ids []string, found []*models.DetectsAlert) (missing []string, unique int) {
	have := make(map[string]bool, len(found))
	for _, a := range found {
		if a != nil {
			have[falcon.Deref(a.CompositeID)] = true
		}
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if !have[id] {
			missing = append(missing, id)
		}
	}
	return missing, len(seen)
}
