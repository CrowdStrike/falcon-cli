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
		Annotations: map[string]string{
			cmdutil.AnnotationScopes: "Falcon Container Image: Read\n" +
				"Falcon Container Image: Write",
		},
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
	Headers: []string{"ID", "NAME", "DESCRIPTION", "ENABLED", "PRECEDENCE", "UPDATED"},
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
			deref(r.PolicyID),
			deref(r.Name),
			deref(r.Description),
			enabled,
			precedence,
			deref(r.UpdatedAt),
		}
	},
}

func newCmdPoliciesList(f *factory.Factory) *cobra.Command {
	var out string

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List image assessment policies",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Falcon Container Image: Read"},
		Long:        templates.LongDesc(`List all container image assessment policies.`),
		Example: templates.Examples(`
            # List all image assessment policies
            falcon image-assessment list

            # Output as JSON
            falcon image-assessment list --output json
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			policies, err := imageassessment.List(cmd.Context(), client)
			if err != nil {
				return err
			}

			printer := output.NewPrinter(output.Format(out), policyTableDef)
			return printer.Print(f.IOStreams.Out, policies)
		},
	}

	cmdutil.AddOutputFlag(cmd, &out)
	return cmd
}

func newCmdPoliciesCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		name        string
		description string
	}{}

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create an image assessment policy",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Falcon Container Image: Write"},
		Example: templates.Examples(`
            # Create a new policy
            falcon image-assessment create --name "Production Images" --description "Policy for prod"
        `),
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

			if len(created) > 0 {
				p := created[0]
				fmt.Fprintf(f.IOStreams.Out, "Created image assessment policy: %s (%s)\n", deref(p.Name), deref(p.PolicyID))
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&opts.name, "name", "", "Policy name (required)")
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

	cmd := &cobra.Command{
		Use:         "update",
		Short:       "Update an image assessment policy",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Falcon Container Image: Write"},
		Example: templates.Examples(`
            # Enable a policy
            falcon image-assessment update --id <uuid> --enabled true

            # Rename a policy
            falcon image-assessment update --id <uuid> --name "New Name"
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "update image assessment policy " + opts.id, Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			// Every field is sent, flag set or not, as the command always has.
			updated, err := imageassessment.Update(cmd.Context(), client, imageassessment.UpdateParams{
				ID:          opts.id,
				Name:        &opts.name,
				Description: &opts.description,
				Enabled:     &opts.enabled,
			})
			if err != nil {
				return err
			}

			if len(updated) > 0 {
				p := updated[0]
				fmt.Fprintf(f.IOStreams.Out, "Updated image assessment policy: %s (%s)\n", deref(p.Name), deref(p.PolicyID))
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&opts.id, "id", "", "Policy UUID (required)")
	cmd.Flags().StringVar(&opts.name, "name", "", "Policy name")
	cmd.Flags().StringVar(&opts.description, "description", "", "Policy description")
	cmd.Flags().BoolVar(&opts.enabled, "enabled", true, "Whether the policy is enabled")
	_ = cmd.MarkFlagRequired("id")
	return cmd
}

func newCmdPoliciesDelete(f *factory.Factory) *cobra.Command {
	var id string

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "delete",
		Short:       "Delete an image assessment policy",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Falcon Container Image: Write"},
		RunE: func(cmd *cobra.Command, _ []string) error {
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

			fmt.Fprintf(f.IOStreams.Out, "Deleted image assessment policy: %s\n", id)
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&id, "id", "", "Policy UUID to delete (required)")
	_ = cmd.MarkFlagRequired("id")
	return cmd
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
