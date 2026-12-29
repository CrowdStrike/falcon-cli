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

// NewOCICmd represents the cloud-registration oci command group.
func NewOCICmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "oci",
		Short: "Manage OCI account registrations",
		Annotations: cmdutil.Annotations(
			falcon.ScopeOCIRegistrationRead,
			falcon.ScopeOCIRegistrationWrite,
		),
		Long: templates.LongDesc(`List, register, and delete OCI (Oracle Cloud) account registrations.`),
	}

	cmd.AddCommand(
		newCmdOCIList(f),
		newCmdOCICreate(f),
		newCmdOCIDelete(f),
	)
	return cmd
}

var ociAccountTableDef = &output.TableDefinition{
	Headers: []string{"HOME_REGION", "STATUS", "REGISTRATION_ID"},
	ID:      "REGISTRATION_ID",
	RowFunc: func(item any) []string {
		r, ok := item.(*models.DomainOCITenancyV1)
		if !ok || r == nil {
			return nil
		}
		regID := ""
		if r.RegistrationID != nil {
			regID = *r.RegistrationID
		}
		homeRegion := ""
		if r.HomeRegion != nil {
			homeRegion = *r.HomeRegion
		}
		status := ""
		if r.OverallStatus != nil {
			status = *r.OverallStatus
		}
		return []string{
			homeRegion,
			status,
			regID,
		}
	},
}

// ociListOptions are the flags of oci list.
type ociListOptions struct {
	Paging cmdutil.ListPaging
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

func newCmdOCIList(f *factory.Factory) *cobra.Command {
	opts := &ociListOptions{}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List registered OCI tenancies",
		Annotations: cmdutil.Annotations(falcon.ScopeOCIRegistrationRead),
		Long: templates.LongDesc(`
			List the OCI tenancies registered with Falcon Cloud Security.

			--limit is the number of tenancies to return (30 by default; set
			page_size in the config to change it), and --all returns every
			one. The CLI fetches the pages itself. When more tenancies are
			registered and stdout is a terminal or AI_AGENT is set, a note on
			stderr says how many.`),
		Example: templates.Examples(`
            # The first tenancies (30 by default; set page_size in the config to change it)
            falcon cloud-registration oci list

            # Every registered tenancy, as JSON
            falcon cloud-registration oci list --all --output json
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runOCIList(cmd, f, opts)
		},
	}

	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, ociAccountTableDef)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, ociAccountTableDef)
	return cmd
}

func runOCIList(cmd *cobra.Command, f *factory.Factory, opts *ociListOptions) error {
	client, err := f.FalconClient()
	if err != nil {
		return err
	}
	ios := f.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, registration.MaxOCIPage, "tenancies")
	resources, total, err := registration.ListOCITenancies(cmd.Context(), client, registration.ListParams{
		Limit: opts.Paging.Limit,
		All:   opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	if err := output.NewPrinter(output.Format(opts.Output), ociAccountTableDef, opts.Table.ToOutputTableOptions()).Print(ios.Out, output.FilterAndSort(resources, ociAccountTableDef, opts.Client.ToFilterOptions())); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(resources), total, 0, "tenancies")
	}
	return nil
}

func newCmdOCICreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		tenancyOcid string
		homeRegion  string
		userEmail   string
	}{}

	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Register an OCI tenancy",
		Annotations: cmdutil.Annotations(falcon.ScopeOCIRegistrationWrite),
		Long:        templates.LongDesc(`Register a new OCI tenancy with Falcon Cloud Security.`),
		Example: templates.Examples(`
            # Register an OCI tenancy
            falcon cloud-registration oci create --tenancy-ocid <ocid> --home-region us-ashburn-1 --user-email admin@example.com
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "register OCI tenancy " + opts.tenancyOcid, Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			tenancies, err := registration.CreateOCITenancy(cmd.Context(), client, registration.OCICreateParams{
				TenancyOCID: opts.tenancyOcid,
				HomeRegion:  opts.homeRegion,
				UserEmail:   opts.userEmail,
			})
			if err != nil {
				return err
			}

			if len(tenancies) == 0 {
				return nil
			}
			// The response has no registration ID, so print the tenancy.
			return cmdutil.PrintCreated(f.IOStreams.Out, createOut, tenancies[0], falcon.Deref(tenancies[0].TenancyOcid))
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &createOut)
	cmd.Flags().StringVar(&opts.tenancyOcid, "tenancy-ocid", "", "OCI tenancy OCID")
	cmd.Flags().StringVar(&opts.homeRegion, "home-region", "", "OCI home region")
	cmd.Flags().StringVar(&opts.userEmail, "user-email", "", "User email for notifications")
	_ = cmd.MarkFlagRequired("tenancy-ocid")
	_ = cmd.MarkFlagRequired("home-region")
	_ = cmd.MarkFlagRequired("user-email")
	return cmd
}

func newCmdOCIDelete(f *factory.Factory) *cobra.Command {
	return cmdutil.NewDeleteCmd(f, cmdutil.DeleteCmd{
		Arg:         "registration-id",
		IDs:         "OCI registration IDs",
		Noun:        "OCI registration",
		Short:       "Delete OCI registrations",
		Annotations: cmdutil.Annotations(falcon.ScopeOCIRegistrationWrite),
		Long:        `Delete one or more OCI tenancy registrations from Falcon Cloud Security, by registration ID, as oci list shows it.`,
		Example: templates.Examples(`
			# Delete an OCI tenancy registration
			falcon cloud-registration oci delete <registration-id>

			# See what a delete would do, then do it without a prompt
			falcon cloud-registration oci delete <registration-id> <registration-id> --dry-run
			falcon cloud-registration oci delete <registration-id> <registration-id> --yes
		`),
		Delete: registration.DeleteOCITenancies,
	})
}
