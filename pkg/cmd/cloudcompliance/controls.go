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
	"errors"
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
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
		Annotations: cmdutil.Annotations(
			falcon.ScopeCloudPoliciesRead,
			falcon.ScopeCloudPoliciesWrite,
		),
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
	Headers: []string{"CODE", "NAME", "AUTHORITY", "SECTION", "REQUIREMENT", "ORIGIN", "UUID"},
	ID:      "UUID",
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
			str(r.UUID),
		}
	},
}

// controlsListOptions are the flags of controls list.
type controlsListOptions struct {
	Filter string
	Paging cmdutil.ListPaging
	Sort   string
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

func newCmdControlsList(f *factory.Factory) *cobra.Command {
	opts := &controlsListOptions{}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List compliance controls",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesRead),
		Long: templates.LongDesc(`
			List compliance controls with optional FQL filtering.

			--limit is the number of controls to return (30 by default; set
			page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself. When more controls match
			and stdout is a terminal or AI_AGENT is set, a note on stderr says
			how many.`),
		Example: templates.Examples(`
            # The first controls (30 by default; set page_size in the config to change it)
            falcon cloud-compliance controls list

            # Filter by authority
            falcon cloud-compliance controls list --filter "compliance_control_authority:'CIS'"

            # Every CIS control
            falcon cloud-compliance controls list --all --filter "compliance_control_authority:'CIS'"
        `),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runControlsList(cmd, f, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, controlTableDef)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, controlTableDef)
	return cmd
}

func runControlsList(cmd *cobra.Command, f *factory.Factory, opts *controlsListOptions) error {
	client, err := f.FalconClient()
	if err != nil {
		return err
	}
	ios := f.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, compliance.MaxControlsPage, "controls")
	resources, total, err := compliance.ListControls(cmd.Context(), client, compliance.ListControlsParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Paging.Limit,
		All:    opts.Paging.All,
	}, walk.Page)
	err = walk.Done(err)
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	if err := output.NewPrinter(output.Format(opts.Output), controlTableDef, opts.Table.ToOutputTableOptions()).Print(ios.Out, output.FilterAndSort(resources, controlTableDef, opts.Client.ToFilterOptions())); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(resources), total, 0, "controls")
	}
	return nil
}

func newCmdControlsGet(f *factory.Factory) *cobra.Command {
	return cmdutil.NewGetCmd(f, cmdutil.GetCmd[*models.ApimodelsControl]{
		Arg:         "id",
		Noun:        "compliance control",
		Short:       "Get compliance controls by ID",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesRead),
		Long:        `Get one or more compliance controls by ID.`,
		Example: templates.Examples(`
			# Get a compliance control
			falcon cloud-compliance controls get <id>

			# Get the controls that match a filter, as JSON
			falcon cloud-compliance controls list --filter "compliance_control_authority:'CIS'" --columns uuid --no-headers |
			  falcon cloud-compliance controls get - --output json
		`),
		Table: controlTableDef,
		Get:   compliance.GetControls,
		ID:    func(c *models.ApimodelsControl) string { return str(c.UUID) },
	})
}

func newCmdControlsCreate(f *factory.Factory) *cobra.Command {
	opts := struct {
		name        string
		description string
		frameworkID string
		sectionName string
	}{}

	var write cmdutil.WriteOptions
	var createOut string

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a compliance control",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long: templates.LongDesc(`
			Create a compliance control in a section of a framework. The
			name, the framework ID and the section name are required.`),
		Example: templates.Examples(`
			# Create a control in a framework
			falcon cloud-compliance controls create --name "Encryption at rest" --framework-id <framework-id> --section-name "Data Protection"
		`),
		Args: cobra.NoArgs,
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

			if c == nil {
				return nil
			}
			return cmdutil.PrintCreated(f.IOStreams.Out, createOut, c, str(c.UUID))
		},
	}

	cmdutil.AddWriteFlags(cmd, &write)
	cmdutil.AddOutputFlag(cmd, &createOut)
	cmd.Flags().StringVar(&opts.name, "name", "", "Control name")
	cmd.Flags().StringVar(&opts.description, "description", "", "Control description")
	cmd.Flags().StringVar(&opts.frameworkID, "framework-id", "", "Framework UUID")
	cmd.Flags().StringVar(&opts.sectionName, "section-name", "", "Section name")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("framework-id")
	_ = cmd.MarkFlagRequired("section-name")
	return cmd
}

func newCmdControlsDelete(f *factory.Factory) *cobra.Command {
	return cmdutil.NewDeleteCmd(f, cmdutil.DeleteCmd{
		Arg:         "id",
		Noun:        "compliance control",
		Short:       "Delete compliance controls",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesWrite),
		Long:        `Delete one or more compliance controls by ID.`,
		Example: templates.Examples(`
			# Delete a compliance control
			falcon cloud-compliance controls delete <id>

			# See what a delete would do, then do it without a prompt
			falcon cloud-compliance controls delete <id> <id> --dry-run
			falcon cloud-compliance controls delete <id> <id> --yes
		`),
		Delete: compliance.DeleteControls,
	})
}
