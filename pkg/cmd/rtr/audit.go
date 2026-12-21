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
	"context"
	"fmt"
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	falconrtr "github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

const defaultAuditLimit = int64(100)

// NewCmdAudit represents the rtr audit command group.
func NewCmdAudit(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "audit",
		Short:       "View the Real Time Response audit log",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Real time response audit: Read"},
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
	Limit        int64
	All          bool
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
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Real time response audit: Read"},
		Long: templates.LongDesc(`
			List RTR sessions from the audit log, oldest first unless --sort is
			given. The log keeps about 90 days.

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

			# Sessions started by API clients
			falcon rtr audit list --filter "user_id:'api-client-*'"
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAuditList(cmd.Context(), opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmd.Flags().StringVar(&opts.Sort, "sort", "", "Sort expression (e.g. \"created_at|desc\")")
	cmd.Flags().Int64Var(&opts.Limit, "limit", defaultAuditLimit,
		fmt.Sprintf("Sessions per page, 1-%d", falconrtr.MaxAuditLimit))
	cmd.Flags().BoolVar(&opts.All, "all", false, "Fetch every page of results; --limit sets the page size")
	cmd.Flags().BoolVar(&opts.WithCommands, "with-commands", false, "Include each session's command log")
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)
	return cmd
}

func runAuditList(ctx context.Context, opts *auditListOptions) error {
	if opts.Limit < 1 || opts.Limit > falconrtr.MaxAuditLimit {
		return fmt.Errorf("--limit %d is out of range: must be between 1 and %d", opts.Limit, falconrtr.MaxAuditLimit)
	}
	if err := cmdutil.ValidateFQLFilter(opts.Filter); err != nil {
		return err
	}
	c, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	res, err := falconrtr.ListAudit(ctx, c, falconrtr.AuditParams{
		Filter:       opts.Filter,
		Sort:         opts.Sort,
		Limit:        opts.Limit,
		All:          opts.All,
		WithCommands: opts.WithCommands,
	})
	if err != nil {
		return err
	}

	def := auditTableDef(opts.WithCommands)
	sessions := output.FilterAndSort(res.Sessions, def, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), def, opts.Table.ToOutputTableOptions())
	if err := printer.Print(opts.Factory.IOStreams.Out, sessions); err != nil {
		return err
	}

	if res.More {
		total := ""
		if res.Total > 0 {
			total = fmt.Sprintf(" of %d", res.Total)
		}
		fmt.Fprintf(opts.Factory.IOStreams.ErrOut,
			"\nShowing %d%s matching sessions. Pass --all to fetch the rest.\n", len(res.Sessions), total)
	}
	return nil
}

func auditTableDef(withCommands bool) *output.TableDefinition {
	headers := []string{"ID", "HOSTNAME", "USER", "ORIGIN", "CREATED", "DELETED"}
	if withCommands {
		headers = append(headers, "COMMANDS")
	}
	return &output.TableDefinition{
		Headers: headers,
		RowFunc: func(item any) []string {
			s, ok := item.(*models.DomainSession)
			if !ok || s == nil {
				return make([]string, len(headers))
			}
			row := []string{
				falcon.Deref(s.ID),
				falcon.Deref(s.Hostname),
				falcon.Deref(s.UserID),
				falcon.Deref(s.Origin),
				cmdutil.FormatDate(s.CreatedAt),
				cmdutil.FormatDate(s.DeletedAt),
			}
			if withCommands {
				row = append(row, strconv.Itoa(len(s.Logs)))
			}
			return row
		},
	}
}
