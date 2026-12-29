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

package cloudregistration

import (
	"errors"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/registration"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewGCPCmd represents the cloud-registration gcp command group.
func NewGCPCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gcp",
		Short: "Manage GCP account registrations",
		Annotations: cmdutil.Annotations(
			falcon.ScopeGCPRegistrationWrite,
			falcon.ScopeCSPMRegistrationRead,
		),
		Long: templates.LongDesc(`List, register, and delete GCP cloud account registrations.`),
	}

	cmd.AddCommand(
		newCmdGCPList(f),
		newCmdGCPCreate(f),
		newCmdGCPDelete(f),
	)
	return cmd
}

var gcpAccountTableDef = &output.TableDefinition{
	// The account's ID is parent_id: a project ID or an organization ID, as
	// parent_type says. Live, project_id is empty for most accounts. gcp
	// delete takes a registration ID, which DomainGCPAccountV1 does not carry.
	Headers: []string{"DISPLAY_NAME", "PARENT_TYPE", "CSPM", "STATUS", "PARENT_ID"},
	ID:      "PARENT_ID",
	RowFunc: func(item any) []string {
		r, ok := item.(*models.DomainGCPAccountV1)
		if !ok || r == nil {
			return nil
		}
		cspm := "disabled"
		if r.CspmEnabled != nil && *r.CspmEnabled {
			cspm = "enabled"
		}
		status := "registered"
		if len(r.Conditions) > 0 && r.Conditions[0] != nil {
			if r.Conditions[0].Status != nil {
				status = *r.Conditions[0].Status
			}
		}
		return []string{
			r.DisplayName,
			r.ParentType,
			cspm,
			status,
			falcon.Deref(r.ParentID),
		}
	},
}

// gcpListOptions are the flags of gcp list.
type gcpListOptions struct {
	Paging cmdutil.ListPaging
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

func newCmdGCPList(f *factory.Factory) *cobra.Command {
	opts := &gcpListOptions{}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List registered GCP accounts",
		Annotations: cmdutil.Annotations(falcon.ScopeCSPMRegistrationRead),
		Long: templates.LongDesc(`
			List the GCP accounts (projects and organizations) registered with Falcon Cloud Security.

			--limit is the number of accounts to return (30 by default; set
			page_size in the config to change it), and --all returns every
			one. The CLI fetches the pages itself. When more accounts are
			registered and stdout is a terminal or AI_AGENT is set, a note on
			stderr says how many.`),
		Example: templates.Examples(`
            # The first accounts (30 by default; set page_size in the config to change it)
            falcon cloud-registration gcp list

            # Every registered account, as JSON
            falcon cloud-registration gcp list --all --output json
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runGCPList(cmd, f, opts)
		},
	}

	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, gcpAccountTableDef)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, gcpAccountTableDef)
	return cmd
}

func runGCPList(cmd *cobra.Command, f *factory.Factory, opts *gcpListOptions) error {
	client, err := f.FalconClient()
	if err != nil {
		return err
	}
	ios := f.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, registration.MaxGCPPage, "accounts")
	resources, total, err := registration.ListGCPAccounts(cmd.Context(), client, registration.ListParams{
		Limit: opts.Paging.Limit,
		All:   opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	if err := output.NewPrinter(output.Format(opts.Output), gcpAccountTableDef, opts.Table.ToOutputTableOptions()).Print(ios.Out, output.FilterAndSort(resources, gcpAccountTableDef, opts.Client.ToFilterOptions())); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(resources), total, 0, "accounts")
	}
	return nil
}

func newCmdGCPCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		entityID         string
		infraProjectID   string
		deploymentMethod string
	}{}

	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Register a GCP project",
		Annotations: cmdutil.Annotations(falcon.ScopeGCPRegistrationWrite),
		Long:        templates.LongDesc(`Register a new GCP project/organization with Falcon Cloud Security.`),
		Example: templates.Examples(`
            # Register a GCP project
            falcon cloud-registration gcp create --entity-id <project-number> --infra-project-id <project-id> --deployment-method terraform-native
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "register GCP project " + opts.infraProjectID, Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			registrations, err := registration.CreateGCPRegistration(cmd.Context(), client, registration.GCPCreateParams{
				EntityID:         opts.entityID,
				InfraProjectID:   opts.infraProjectID,
				DeploymentMethod: opts.deploymentMethod,
			})
			if err != nil {
				return err
			}

			if len(registrations) == 0 {
				return nil
			}
			// gcp delete takes the registration ID.
			return cmdutil.PrintCreated(f.IOStreams.Out, createOut, registrations[0], registrations[0].RegistrationID)
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &createOut)
	cmd.Flags().StringVar(&opts.entityID, "entity-id", "", "GCP project number or organization ID")
	cmd.Flags().StringVar(&opts.infraProjectID, "infra-project-id", "", "Infrastructure project ID")
	cmdutil.StringChoiceVar(cmd, &opts.deploymentMethod, "deployment-method", "terraform-native", "Deployment method", registration.GCPDeploymentMethods)
	_ = cmd.MarkFlagRequired("entity-id")
	_ = cmd.MarkFlagRequired("infra-project-id")
	return cmd
}

func newCmdGCPDelete(f *factory.Factory) *cobra.Command {
	return cmdutil.NewDeleteCmd(f, cmdutil.DeleteCmd{
		Arg:         "registration-id",
		Noun:        "GCP registration",
		IDs:         "GCP registration IDs",
		Short:       "Delete GCP registrations",
		Annotations: cmdutil.Annotations(falcon.ScopeGCPRegistrationWrite),
		Long: `
			Delete one or more GCP registrations from Falcon Cloud Security, by
			registration ID. The registration ID comes from the newer GCP
			registration API (cloud-security-registration-google-cloud), not
			from gcp list, which reads the legacy accounts and has no
			registration ID. See
			https://github.com/CrowdStrike/falcon-cli/issues/94.`,
		Example: templates.Examples(`
			# Delete a GCP registration
			falcon cloud-registration gcp delete <registration-id>

			# See what a delete would do, then do it without a prompt
			falcon cloud-registration gcp delete <registration-id> <registration-id> --dry-run
			falcon cloud-registration gcp delete <registration-id> <registration-id> --yes
		`),
		Delete: registration.DeleteGCPRegistrations,
	})
}
