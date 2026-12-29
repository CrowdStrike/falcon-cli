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
	"fmt"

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

// NewAzureCmd represents the cloud-registration azure command group.
func NewAzureCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "azure",
		Short: "Manage Azure account registrations",
		Annotations: cmdutil.Annotations(
			falcon.ScopeAzureRegistrationWrite,
			falcon.ScopeCSPMRegistrationRead,
		),
		Long: templates.LongDesc(`List, register, update, and delete Azure cloud account registrations.`),
	}

	cmd.AddCommand(
		newCmdAzureList(f),
		newCmdAzureCreate(f),
		newCmdAzureDelete(f),
	)
	return cmd
}

var azureAccountTableDef = &output.TableDefinition{
	Headers: []string{"TENANT_ID", "ACCOUNT_TYPE", "CLIENT_ID", "STATUS"},
	RowFunc: func(item any) []string {
		r, ok := item.(*models.RegistrationAzureAccountV1Ext)
		if !ok || r == nil {
			return nil
		}
		status := "registered"
		if len(r.Conditions) > 0 && r.Conditions[0] != nil {
			if r.Conditions[0].Status != nil {
				status = *r.Conditions[0].Status
			}
		}
		tenantID := ""
		if r.TenantID != "" {
			tenantID = r.TenantID
		}
		return []string{
			tenantID,
			r.AccountType,
			r.ClientID,
			status,
		}
	},
}

// azureListOptions are the flags of azure list.
type azureListOptions struct {
	Paging cmdutil.ListPaging
	Output string
	Table  cmdutil.TableFormattingOptions
}

func newCmdAzureList(f *factory.Factory) *cobra.Command {
	opts := &azureListOptions{}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List registered Azure tenants",
		Annotations: cmdutil.Annotations(falcon.ScopeCSPMRegistrationRead),
		Long: templates.LongDesc(`
			List the Azure tenants registered with Falcon Cloud Security.

			--limit is the number of tenants to return (30 by default; set
			page_size in the config to change it), and --all returns every
			one. The CLI fetches the pages itself. When more tenants are
			registered and stdout is a terminal or AI_AGENT is set, a note on
			stderr says how many.`),
		Example: templates.Examples(`
            # The first tenants (30 by default; set page_size in the config to change it)
            falcon cloud-registration azure list

            # Every registered tenant, as JSON
            falcon cloud-registration azure list --all --output json
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAzureList(cmd, f, opts)
		},
	}

	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, azureAccountTableDef.Headers)
	return cmd
}

func runAzureList(cmd *cobra.Command, f *factory.Factory, opts *azureListOptions) error {
	client, err := f.FalconClient()
	if err != nil {
		return err
	}
	ios := f.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, registration.MaxAzurePage, "tenants")
	resources, total, err := registration.ListAzureAccounts(cmd.Context(), client, registration.ListParams{
		Limit: opts.Paging.Limit,
		All:   opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	if err := output.NewPrinter(output.Format(opts.Output), azureAccountTableDef, opts.Table.ToOutputTableOptions()).Print(ios.Out, resources); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(resources), total, 0, "tenants")
	}
	return nil
}

func newCmdAzureCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		tenantID string
	}{}

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Register an Azure tenant",
		Annotations: cmdutil.Annotations(falcon.ScopeAzureRegistrationWrite),
		Long:        templates.LongDesc(`Register a new Azure tenant with Falcon Cloud Security.`),
		Example: templates.Examples(`
            # Register an Azure tenant
            falcon cloud-registration azure create --tenant-id <uuid>
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "register Azure tenant " + opts.tenantID, Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			registrations, err := registration.CreateAzureRegistration(cmd.Context(), client, opts.tenantID)
			if err != nil {
				return err
			}

			if len(registrations) > 0 {
				r := registrations[0]
				tenantID := ""
				if r.TenantID != nil {
					tenantID = *r.TenantID
				}
				fmt.Fprintf(f.IOStreams.Out, "Registered Azure tenant: %s\n", tenantID)
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&opts.tenantID, "tenant-id", "", "Azure tenant ID (required)")
	_ = cmd.MarkFlagRequired("tenant-id")
	return cmd
}

func newCmdAzureDelete(f *factory.Factory) *cobra.Command {
	var tenantIDs []string

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "delete",
		Short:       "Delete Azure tenant registrations",
		Annotations: cmdutil.Annotations(falcon.ScopeAzureRegistrationWrite),
		Long:        templates.LongDesc(`Delete one or more Azure tenant registrations from Falcon Cloud Security.`),
		Example: templates.Examples(`
            # Delete an Azure registration
            falcon cloud-registration azure delete --tenant-ids <uuid>
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "delete " + cmdutil.Count(len(tenantIDs), "Azure registration", "Azure registrations"), Fields: []cmdutil.PlanField{cmdutil.IDsField(tenantIDs)}})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			if err := registration.DeleteAzureRegistrations(cmd.Context(), client, tenantIDs); err != nil {
				return err
			}

			fmt.Fprintf(f.IOStreams.Out, "Deleted %d Azure registration(s)\n", len(tenantIDs))
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringSliceVar(&tenantIDs, "tenant-ids", nil, "Azure tenant IDs to delete (required)")
	_ = cmd.MarkFlagRequired("tenant-ids")
	return cmd
}
