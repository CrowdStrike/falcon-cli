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

package imageassessment

import (
	"fmt"
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/imageassessment"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewImageAssessmentCmd represents the image-assessment command group.
func NewImageAssessmentCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "image-assessment",
		Short: "Manage image assessment policies",
		Annotations: cmdutil.Annotations(
			falcon.ScopeContainerImageRead,
			falcon.ScopeContainerImageWrite,
		),
		Long: templates.LongDesc(`
            Manage container image assessment policies.
            Policies define how container images are scanned and evaluated for security issues.`),
	}

	cmd.AddCommand(
		newCmdPoliciesList(f),
		newCmdPoliciesCreate(f),
		newCmdPoliciesUpdate(f),
		newCmdPoliciesDelete(f),
	)
	return cmd
}

var policyTableDef = &output.TableDefinition{
	Headers: []string{"NAME", "DESCRIPTION", "ENABLED", "PRECEDENCE", "UPDATED", "POLICY_ID"},
	ID:      "POLICY_ID",
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ModelsAPIPolicyEntity)
		if !ok || r == nil {
			return nil
		}
		enabled := "false"
		if r.IsEnabled != nil && *r.IsEnabled {
			enabled = "true"
		}
		precedence := ""
		if r.Precedence != nil {
			precedence = fmt.Sprintf("%d", *r.Precedence)
		}
		return []string{
			deref(r.Name),
			deref(r.Description),
			enabled,
			precedence,
			cmdutil.FormatDateString(r.UpdatedAt),
			deref(r.PolicyID),
		}
	},
}

func newCmdPoliciesList(f *factory.Factory) *cobra.Command {
	var out string
	var table cmdutil.TableFormattingOptions
	var client cmdutil.ClientFilterOptions

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List image assessment policies",
		Annotations: cmdutil.Annotations(falcon.ScopeContainerImageRead),
		Long:        templates.LongDesc(`List all container image assessment policies.`),
		Example: templates.Examples(`
            # List all image assessment policies
            falcon image-assessment list

            # Output as JSON
            falcon image-assessment list --output json
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			policies, err := imageassessment.List(cmd.Context(), falconClient)
			if err != nil {
				return err
			}

			printer := output.NewPrinter(output.Format(out), policyTableDef, table.ToOutputTableOptions())
			return printer.Print(f.IOStreams.Out, output.FilterAndSort(policies, policyTableDef, client.ToFilterOptions()))
		},
	}

	cmdutil.AddOutputFlag(cmd, &out)
	cmdutil.AddTableFormattingFlags(cmd, &table, policyTableDef)
	cmdutil.AddClientFilterFlags(cmd, &client, policyTableDef)
	return cmd
}

func newCmdPoliciesCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		name        string
		description string
	}{}

	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create an image assessment policy",
		Annotations: cmdutil.Annotations(falcon.ScopeContainerImageWrite),
		Long: templates.LongDesc(`
			Create a container image assessment policy. The name is required.`),
		Example: templates.Examples(`
			# Create a new policy
			falcon image-assessment create --name "Production Images" --description "Policy for prod"
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "create image assessment policy " + strconv.Quote(opts.name), Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			created, err := imageassessment.Create(cmd.Context(), client, imageassessment.CreateParams{
				Name:        opts.name,
				Description: opts.description,
			})
			if err != nil {
				return err
			}

			if len(created) == 0 {
				return nil
			}
			return cmdutil.PrintRecord(f.IOStreams.Out, createOut, created[0], deref(created[0].PolicyID))
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &createOut)
	cmd.Flags().StringVar(&opts.name, "name", "", "Policy name")
	cmd.Flags().StringVar(&opts.description, "description", "", "Policy description")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func newCmdPoliciesUpdate(f *factory.Factory) *cobra.Command {
	opts := struct {
		id          string
		name        string
		description string
		enabled     bool
	}{}

	var write cmdutil.WriteOptions
	var updateOut string

	cmd := &cobra.Command{
		Use:         "update <id>",
		Short:       "Update an image assessment policy",
		Annotations: cmdutil.Annotations(falcon.ScopeContainerImageWrite),
		Long: templates.LongDesc(`
			Update a container image assessment policy by ID. Only the flags
			you set are changed.`),
		Example: templates.Examples(`
			# Enable a policy
			falcon image-assessment update <id> --enabled

			# Rename a policy
			falcon image-assessment update <id> --name "New Name"

			# See what an update would do
			falcon image-assessment update <id> --enabled=false --dry-run
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.id = args[0]
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "update image assessment policy " + opts.id, Fields: cmdutil.FlagFields(cmd, true)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			p := imageassessment.UpdateParams{ID: opts.id}
			if cmd.Flags().Changed("name") {
				p.Name = &opts.name
			}
			if cmd.Flags().Changed("description") {
				p.Description = &opts.description
			}
			if cmd.Flags().Changed("enabled") {
				p.Enabled = &opts.enabled
			}
			updated, err := imageassessment.Update(cmd.Context(), client, p)
			if err != nil {
				return err
			}

			if len(updated) == 0 {
				return nil
			}
			return cmdutil.PrintRecord(f.IOStreams.Out, updateOut, updated[0], deref(updated[0].PolicyID))
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &updateOut)
	cmd.Flags().StringVar(&opts.name, "name", "", "Policy name")
	cmd.Flags().StringVar(&opts.description, "description", "", "Policy description")
	cmd.Flags().BoolVar(&opts.enabled, "enabled", false, "Enable (--enabled) or disable (--enabled=false) the policy")
	return cmd
}

func newCmdPoliciesDelete(f *factory.Factory) *cobra.Command {
	var (
		write cmdutil.WriteOptions
		out   string
		tbl   cmdutil.TableFormattingOptions
	)
	table := cmdutil.ItemResultTable("POLICY_ID")

	cmd := &cobra.Command{
		Use:         "delete <id>",
		Short:       "Delete an image assessment policy",
		Annotations: cmdutil.Annotations(falcon.ScopeContainerImageWrite),
		Long: templates.LongDesc(`
			Delete a container image assessment policy by ID. The API deletes
			one policy per call, so the command takes exactly one ID. It
			prints a row with the result, as every delete does.`),
		Example: templates.Examples(`
			# Delete a policy
			falcon image-assessment delete <id>

			# See what a delete would do, then do it without a prompt
			falcon image-assessment delete <id> --dry-run
			falcon image-assessment delete <id> --yes
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "delete image assessment policy " + id, Fields: nil})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			if err := imageassessment.Delete(cmd.Context(), client, id); err != nil {
				return err
			}
			return cmdutil.PrintItems(f.IOStreams.Out, out, table, &tbl, []cmdutil.ItemResult{{ID: id, Result: cmdutil.ResultDeleted}})
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &out)
	cmdutil.AddTableFormattingFlags(cmd, &tbl, table)
	return cmd
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
