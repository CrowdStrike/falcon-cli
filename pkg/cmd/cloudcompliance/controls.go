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

package cloudcompliance

import (
	"fmt"
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/compliance"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdControls represents the compliance controls command group.
func NewCmdControls(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "controls",
		Short: "Manage compliance controls",
		Annotations: map[string]string{
			cmdutil.AnnotationScopes: "Cloud Security Policies: Read\n" +
				"Cloud Security Policies: Write",
		},
		Long: templates.LongDesc(`List, get, create, update, and delete compliance controls within frameworks.`),
	}

	cmd.AddCommand(
		newCmdControlsList(f),
		newCmdControlsGet(f),
		newCmdControlsCreate(f),
		newCmdControlsDelete(f),
	)
	return cmd
}

var controlTableDef = &output.TableDefinition{
	Headers: []string{"CODE", "NAME", "AUTHORITY", "SECTION", "REQUIREMENT", "ORIGIN"},
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ApimodelsControl)
		if !ok || r == nil {
			return nil
		}
		return []string{
			str(r.Code),
			str(r.Name),
			str(r.Authority),
			r.SectionName,
			r.Requirement,
			str(r.Origin),
		}
	},
}

func newCmdControlsList(f *factory.Factory) *cobra.Command {
	opts := struct {
		filter string
		limit  int64
		offset int64
		all    bool
		sort   string
		output string
		table  cmdutil.TableFormattingOptions
	}{}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List compliance controls",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Policies: Read"},
		Long:        templates.LongDesc(`List compliance controls with optional FQL filtering.`),
		Example: templates.Examples(`
            # List all controls
            falcon cloud-compliance controls list

            # Filter by authority
            falcon cloud-compliance controls list --filter "compliance_control_authority:'CIS'"

            # Fetch every CIS control
            falcon cloud-compliance controls list --all --filter "compliance_control_authority:'CIS'"
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			resources, err := compliance.ListControls(cmd.Context(), client, compliance.ListControlsParams{
				Filter: opts.filter,
				Sort:   opts.sort,
				Limit:  opts.limit,
				Offset: opts.offset,
				All:    opts.all,
			})
			if err != nil {
				return err
			}

			// ListControls returns nil when no control IDs matched.
			if resources == nil {
				printer := output.NewPrinter(output.Format(opts.output), controlTableDef)
				return printer.Print(f.IOStreams.Out, nil)
			}

			tableOpts := opts.table.ToOutputTableOptions()
			printer := output.NewPrinter(output.Format(opts.output), controlTableDef, tableOpts)
			return printer.Print(f.IOStreams.Out, resources)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.filter)
	cmdutil.AddPaginationFlags(cmd, &opts.limit, &opts.offset, 100)
	cmdutil.AddAllFlag(cmd, &opts.all, &opts.limit)
	cmdutil.AddSortFlag(cmd, &opts.sort)
	cmdutil.AddOutputFlag(cmd, &opts.output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.table)
	return cmd
}

func newCmdControlsGet(f *factory.Factory) *cobra.Command {
	var ids []string
	var out string

	cmd := &cobra.Command{
		Use:         "get",
		Short:       "Get compliance controls by ID",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Policies: Read"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			resources, err := compliance.GetControls(cmd.Context(), client, ids)
			if err != nil {
				return err
			}

			printer := output.NewPrinter(output.Format(out), controlTableDef)
			return printer.Print(f.IOStreams.Out, resources)
		},
	}

	cmdutil.AddIDsFlag(cmd, &ids, true)
	cmdutil.AddOutputFlag(cmd, &out)
	return cmd
}

func newCmdControlsCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		name        string
		description string
		frameworkID string
		sectionName string
	}{}

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a compliance control",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Policies: Write"},
		Example: templates.Examples(`
            # Create a control in a framework
            falcon cloud-compliance controls create --name "Encryption at rest" --framework-id <uuid> --section-name "Data Protection"
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "create compliance control " + strconv.Quote(opts.name), Fields: cmdutil.FlagFields(cmd, false)})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			c, err := compliance.CreateControl(cmd.Context(), client, compliance.CreateControlParams{
				Name:        opts.name,
				Description: opts.description,
				FrameworkID: opts.frameworkID,
				SectionName: opts.sectionName,
			})
			if err != nil {
				return err
			}

			if c != nil {
				fmt.Fprintf(f.IOStreams.Out, "Created compliance control: %s (%s)\n", str(c.Name), str(c.Code))
			}
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmd.Flags().StringVar(&opts.name, "name", "", "Control name (required)")
	cmd.Flags().StringVar(&opts.description, "description", "", "Control description")
	cmd.Flags().StringVar(&opts.frameworkID, "framework-id", "", "Framework UUID (required)")
	cmd.Flags().StringVar(&opts.sectionName, "section-name", "", "Section name (required)")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("framework-id")
	_ = cmd.MarkFlagRequired("section-name")
	return cmd
}

func newCmdControlsDelete(f *factory.Factory) *cobra.Command {
	var ids []string

	var write cmdutil.WriteOptions

	cmd := &cobra.Command{
		Use:         "delete",
		Short:       "Delete compliance controls",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Cloud Security Policies: Write"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{Action: "delete " + cmdutil.Count(len(ids), "compliance control", "compliance controls"), Fields: []cmdutil.PlanField{cmdutil.IDsField(ids)}})
			if err != nil || !proceed {
				return err
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}

			if err := compliance.DeleteControls(cmd.Context(), client, ids); err != nil {
				return err
			}

			fmt.Fprintf(f.IOStreams.Out, "Deleted %d compliance control(s)\n", len(ids))
			return nil
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddIDsFlag(cmd, &ids, true)
	return cmd
}
