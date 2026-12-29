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
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdGet represents the suppression get command.
func NewCmdGet(f *factory.Factory) *cobra.Command {
	return cmdutil.NewGetCmd(f, cmdutil.GetCmd[*models.ApimodelsSuppressionRule]{
		Arg:         "id",
		Noun:        "suppression rule",
		Short:       "Get suppression rules by ID",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesRead),
		Long:        `Get one or more suppression rules by their IDs.`,
		Example: templates.Examples(`
			# Get a suppression rule
			falcon suppression get <id>

			# Get every suppression rule that matches a filter, as JSON
			falcon suppression list --filter "suppression_reason:'accepted_risk'" --columns id --no-headers |
			  falcon suppression get - --output json
		`),
		Table: suppressionTable,
		Get:   suppression.Get,
		ID:    func(r *models.ApimodelsSuppressionRule) string { return falcon.Deref(r.ID) },
	})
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
	var updateOut string

	cmd := &cobra.Command{
		Use:         "update <id>",
		Short:       "Update a suppression rule",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long:        templates.LongDesc(`Update an existing suppression rule.`),
		Example: templates.Examples(`
			# Update a suppression rule's description
			falcon suppression update <id> --description "Updated reason"

			# Set an expiration date
			falcon suppression update <id> --expiration-date 2025-12-31
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.id = args[0]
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

			if r == nil {
				return nil
			}
			return cmdutil.PrintRecord(f.IOStreams.Out, updateOut, r, falcon.Deref(r.ID))
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &updateOut)
	cmd.Flags().StringVar(&opts.name, "name", "", "New name")
	cmd.Flags().StringVar(&opts.description, "description", "", "New description")
	cmdutil.StringChoiceVar(cmd, &opts.suppressionReason, "reason", "", "New suppression reason", suppression.Reasons)
	cmd.Flags().StringVar(&opts.suppressionExpirationDate, "expiration-date", "", "Expiration date (YYYY-MM-DD)")
	return cmd
}
