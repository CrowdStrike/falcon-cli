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

package rtr

import (
	"errors"
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	falconrtr "github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdAudit represents the rtr audit command group.
func NewCmdAudit(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "audit",
		Short:       "View the Real Time Response audit log",
		Annotations: cmdutil.Annotations(falcon.ScopeRTRAuditRead),
		Long: templates.LongDesc(`
			View the RTR sessions of every user and API client in the CID, from the
			RTR audit log. Unlike rtr sessions list, this includes sessions started
			in the Falcon console, by workflows and by other API clients.`),
	}
	cmd.AddCommand(NewCmdAuditList(f))
	return cmd
}

type auditListOptions struct {
	Factory *factory.Factory

	Filter       string
	Sort         string
	Paging       cmdutil.ListPaging
	WithCommands bool
	Output       string
	Table        cmdutil.TableFormattingOptions
	Client       cmdutil.ClientFilterOptions
}

// NewCmdAuditList represents the rtr audit list command.
func NewCmdAuditList(f *factory.Factory) *cobra.Command {
	opts := &auditListOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List RTR sessions from the audit log",
		Annotations: cmdutil.Annotations(falcon.ScopeRTRAuditRead),
		Long: templates.LongDesc(`
			List RTR sessions from the audit log, oldest first unless --sort is
			given. The log keeps about 90 days.

			--limit is the number of sessions to return (30 by default; set
			page_size in the config to change it), and --all returns every
			match. The CLI fetches the pages itself and stops as soon as it has
			enough, so there is no page token to pass between calls. When more
			sessions match and stdout is a terminal or AI_AGENT is set, a
			note on stderr says how many. A walk of more than 10,000 sessions
			prints a warning on stderr and goes on; press Ctrl-C to stop it.

			--with-commands adds each session's command log (base command, full
			command line and working directory) to json, jsonl and toon output, and
			a COMMANDS count to the table. Command lines can hold sensitive
			arguments.

			Filterable fields include created_at, updated_at, deleted_at, user_id,
			origin, hostname (case-sensitive), aid, offline_queued and
			commands_queued. Sort by created_at, updated_at or deleted_at.`),
		Example: templates.Examples(`
			# Sessions started in the last day, newest first
			falcon rtr audit list --filter "created_at:>'now-1d'" --sort "created_at|desc"

			# Every session on one host, with the commands that were run
			falcon rtr audit list --filter "hostname:'web-01'" --all --with-commands --output json

			# The first 500 sessions started by API clients
			falcon rtr audit list --filter "user_id:'api-client-*'" --limit 500
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAuditList(cmd, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmd.Flags().StringVar(&opts.Sort, "sort", "", "Sort expression (e.g. \"created_at|desc\")")
	cmdutil.AddListPagingFlags(cmd, &opts.Paging, config.PageSize)
	cmd.Flags().BoolVar(&opts.WithCommands, "with-commands", false, "Include each session's command log")
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, auditTableDef(true))
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, auditTableDef(true))
	return cmd
}

func runAuditList(cmd *cobra.Command, opts *auditListOptions) error {
	if err := cmdutil.ValidateFQLFilter(opts.Filter); err != nil {
		return err
	}
	c, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	ios := opts.Factory.IOStreams
	walk := cmdutil.NewWalk(ios, opts.Paging, falconrtr.MaxAuditPage, "sessions")
	res, err := falconrtr.ListAudit(cmd.Context(), c, falconrtr.AuditParams{
		Filter:       opts.Filter,
		Sort:         opts.Sort,
		Limit:        opts.Paging.Limit,
		All:          opts.Paging.All,
		WithCommands: opts.WithCommands,
	}, walk.Page)
	err = walk.Done(err)
	// This endpoint has no depth window, so ErrIncomplete does not happen
	// now; the check keeps the command right if one is added.
	if err != nil && !errors.Is(err, cmdutil.ErrIncomplete) {
		return err
	}

	def := auditTableDef(opts.WithCommands)
	sessions := output.FilterAndSort(res.Sessions, def, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), def, opts.Table.ToOutputTableOptions())
	if err := printer.Print(ios.Out, sessions); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	// The hint is for a person at a terminal or an AI agent; a script that
	// pipes the output gets none.
	if ios.ShowHints() && !opts.Paging.All {
		cmdutil.PrintMoreHint(ios.ErrOut, len(res.Sessions), res.Total, 0, "sessions")
	}
	return nil
}

func auditTableDef(withCommands bool) *output.TableDefinition {
	headers := []string{"HOSTNAME", "USER", "ORIGIN", "CREATED", "DELETED"}
	if withCommands {
		headers = append(headers, "COMMANDS")
	}
	headers = append(headers, "ID")
	return &output.TableDefinition{
		Headers: headers,
		ID:      "ID",
		RowFunc: func(item any) []string {
			s, ok := item.(*models.DomainSession)
			if !ok || s == nil {
				return make([]string, len(headers))
			}
			row := []string{
				falcon.Deref(s.Hostname),
				falcon.Deref(s.UserID),
				falcon.Deref(s.Origin),
				cmdutil.FormatDate(s.CreatedAt),
				cmdutil.FormatDate(s.DeletedAt),
			}
			if withCommands {
				row = append(row, strconv.Itoa(len(s.Logs)))
			}
			return append(row, falcon.Deref(s.ID))
		},
	}
}
