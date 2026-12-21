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

package suppression

import (
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdGet represents the suppression get command.
func NewCmdGet(f *factory.Factory) *cobra.Command {
	var ids []string
	var out string

	cmd := &cobra.Command{
		Use:         "get",
		Short:       "Get suppression rules by ID",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Policies: Read"},
		Long:        templates.LongDesc(`Get one or more suppression rules by their IDs.`),
		Example: templates.Examples(`
            # Get a specific suppression rule
            falcon suppression get --ids <id>
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			rules, err := suppression.Get(cmd.Context(), client, ids)
			if err != nil {
				return err
			}

			printer := output.NewPrinter(output.Format(out), suppressionTable)
			return printer.Print(f.IOStreams.Out, rules)
		},
	}

	cmdutil.AddIDsFlag(cmd, &ids, true)
	cmdutil.AddOutputFlag(cmd, &out)
	return cmd
}

// NewCmdUpdate represents the suppression update command.
func NewCmdUpdate(f *factory.Factory) *cobra.Command {
	opts := struct {
		id                        string
		name                      string
		description               string
		suppressionReason         string
		suppressionExpirationDate string
	}{}

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "update",
		Short:       "Update a suppression rule",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Policies: Write"},
		Long:        templates.LongDesc(`Update an existing suppression rule.`),
		Example: templates.Examples(`
            # Update a suppression rule's description
            falcon suppression update --id <id> --description "Updated reason"

            # Set an expiration date
            falcon suppression update --id <id> --expiration-date 2025-12-31
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "update suppression rule " + opts.id, Fields: cmdutil.FlagFields(cmd, true)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			p := suppression.UpdateParams{ID: opts.id}
			if cmd.Flags().Changed("name") {
				p.Name = &opts.name
			}
			if cmd.Flags().Changed("description") {
				p.Description = &opts.description
			}
			if cmd.Flags().Changed("reason") {
				p.SuppressionReason = &opts.suppressionReason
			}
			if cmd.Flags().Changed("expiration-date") {
				p.SuppressionExpirationDate = &opts.suppressionExpirationDate
			}

			r, err := suppression.Update(cmd.Context(), client, p)
			if err != nil {
				return err
			}

			if r != nil {
				fmt.Fprintf(f.IOStreams.Out, "Updated suppression rule: %s (%s)\n", falcon.Deref(r.Name), falcon.Deref(r.ID))
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&opts.id, "id", "", "Suppression rule ID (required)")
	cmd.Flags().StringVar(&opts.name, "name", "", "New name")
	cmd.Flags().StringVar(&opts.description, "description", "", "New description")
	cmd.Flags().StringVar(&opts.suppressionReason, "reason", "", "Suppression reason")
	cmd.Flags().StringVar(&opts.suppressionExpirationDate, "expiration-date", "", "Expiration date (YYYY-MM-DD)")
	_ = cmd.MarkFlagRequired("id")
	return cmd
}
