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
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdGet represents the alerts get command.
func NewCmdGet(f *factory.Factory) *cobra.Command {
	var out string
	var hidden bool

	cmd := &cobra.Command{
		Use:   "get <composite-id>... | -",
		Short: "Get alerts by composite ID",
		Long: templates.LongDesc(`
			Get one or more alerts by composite ID. Give the IDs as arguments,
			or give "-" to read them from stdin, one per line.`),
		Example: templates.Examples(`
			# One alert, with every field
			falcon alerts get <composite-id> --output json

			# The alerts another command selected
			falcon alerts list --product idp --output csv --columns id --no-headers | falcon alerts get - --output jsonl
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := readIDs(args, f.IOStreams.In)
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
			if missing := len(ids) - len(found); missing > 0 {
				fmt.Fprintf(f.IOStreams.ErrOut, "warning: %d of %d IDs did not match an alert\n", missing, len(ids))
			}
			return output.NewPrinter(output.Format(out), alertTable).Print(f.IOStreams.Out, found)
		},
	}

	cmd.Flags().BoolVar(&hidden, "include-hidden", true, "Include alerts hidden from the Falcon console")
	cmdutil.AddOutputFlag(cmd, &out)
	return cmd
}
