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
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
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
		Annotations: map[string]string{
			cmdutil.AnnotationScopes: "Cloud Security Google Cloud Registration: Write\n" +
				"CSPM registration: Read",
		},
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
	Headers: []string{"DISPLAY_NAME", "PROJECT_ID", "CSPM", "STATUS"},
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
			r.ProjectID,
			cspm,
			status,
		}
	},
}

func newCmdGCPList(f *factory.Factory) *cobra.Command {
	var out string
	var limit int64

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List registered GCP projects",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "CSPM registration: Read"},
		Long:        templates.LongDesc(`List all GCP projects registered with Falcon Cloud Security.`),
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			accounts, err := registration.ListGCPAccounts(cmd.Context(), client, limit)
			if err != nil {
				return err
			}

			printer := output.NewPrinter(output.Format(out), gcpAccountTableDef)
			if accounts == nil {
				return printer.Print(f.IOStreams.Out, nil)
			}
			return printer.Print(f.IOStreams.Out, accounts)
		},
	}

	cmd.Flags().Int64Var(&limit, "limit", 100, "Maximum number of results")
	cmdutil.AddOutputFlag(cmd, &out)
	return cmd
}

func newCmdGCPCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		entityID         string
		infraProjectID   string
		deploymentMethod string
	}{}

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Register a GCP project",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Google Cloud Registration: Write"},
		Long:        templates.LongDesc(`Register a new GCP project/organization with Falcon Cloud Security.`),
		Example: templates.Examples(`
            # Register a GCP project
            falcon cloud-registration gcp create --entity-id <project-number> --infra-project-id <project-id> --deployment-method service_account
        `),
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

			if len(registrations) > 0 {
				fmt.Fprintf(f.IOStreams.Out, "Registered GCP project: %s\n", registrations[0].InfraProjectID)
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&opts.entityID, "entity-id", "", "GCP project number or organization ID (required)")
	cmd.Flags().StringVar(&opts.infraProjectID, "infra-project-id", "", "Infrastructure project ID (required)")
	cmd.Flags().StringVar(&opts.deploymentMethod, "deployment-method", "service_account", "Deployment method (service_account, workload_identity)")
	_ = cmd.MarkFlagRequired("entity-id")
	_ = cmd.MarkFlagRequired("infra-project-id")
	return cmd
}

func newCmdGCPDelete(f *factory.Factory) *cobra.Command {
	var ids []string

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "delete",
		Short:       "Delete GCP registrations",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Google Cloud Registration: Write"},
		Long:        templates.LongDesc(`Delete one or more GCP registrations from Falcon Cloud Security.`),
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "delete " + cmdutil.Count(len(ids), "GCP registration", "GCP registrations"), Fields: []cmdutil.PlanField{cmdutil.IDsField(ids)}})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			if err := registration.DeleteGCPRegistrations(cmd.Context(), client, ids); err != nil {
				return err
			}

			fmt.Fprintf(f.IOStreams.Out, "Deleted %d GCP registration(s)\n", len(ids))
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddIDsFlag(cmd, &ids, true)
	return cmd
}
