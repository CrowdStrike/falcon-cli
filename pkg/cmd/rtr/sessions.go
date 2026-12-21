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

// NewCmdSessions represents the rtr sessions command group.
func NewCmdSessions(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "sessions",
		Short:       "View Real Time Response sessions",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Real time response: Read"},
		Long:        templates.LongDesc(`View the Real Time Response sessions created by this API client.`),
	}
	cmd.AddCommand(NewCmdSessionsList(f))
	return cmd
}

type sessionsListOptions struct {
	Factory *factory.Factory

	Filter string
	Limit  int64
	Offset int64
	Sort   string
	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdSessionsList represents the rtr sessions list command.
func NewCmdSessionsList(f *factory.Factory) *cobra.Command {
	opts := &sessionsListOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List Real Time Response sessions",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Real time response: Read"},
		Long: templates.LongDesc(`
			List Real Time Response sessions. The RTR API returns only the sessions
			created by the calling API client.`),
		Example: templates.Examples(`
			# List open sessions
			falcon rtr sessions list --filter "deleted_at:null"

			# List sessions queued for offline hosts
			falcon rtr sessions list --filter "offline_queued:true+deleted_at:null"
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSessionsList(cmd.Context(), opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddPaginationFlags(cmd, &opts.Limit, &opts.Offset, 100)
	cmdutil.AddSortFlag(cmd, &opts.Sort)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)

	return cmd
}

var sessionTableDef = &output.TableDefinition{
	Headers: []string{"ID", "DEVICE_ID", "HOSTNAME", "PLATFORM", "OFFLINE_QUEUED", "CREATED", "DELETED"},
	RowFunc: func(item any) []string {
		s, ok := item.(*models.DomainSession)
		if !ok || s == nil {
			return []string{"", "", "", "", "", "", ""}
		}
		return []string{
			falcon.Deref(s.ID),
			falcon.Deref(s.DeviceID),
			falcon.Deref(s.Hostname),
			s.PlatformName,
			strconv.FormatBool(falcon.Deref(s.OfflineQueued)),
			cmdutil.FormatDate(s.CreatedAt),
			cmdutil.FormatDate(s.DeletedAt),
		}
	},
}

func runSessionsList(ctx context.Context, opts *sessionsListOptions) error {
	falconClient, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	sessions, err := falconrtr.ListSessions(ctx, falconClient, falconrtr.SessionsParams{
		Filter: opts.Filter,
		Sort:   opts.Sort,
		Limit:  opts.Limit,
		Offset: opts.Offset,
	})
	if err != nil {
		return err
	}

	printer := output.NewPrinter(output.Format(opts.Output), sessionTableDef, opts.Table.ToOutputTableOptions())
	sessions = output.FilterAndSort(sessions, sessionTableDef, opts.Client.ToFilterOptions())

	if err := printer.Print(opts.Factory.IOStreams.Out, sessions); err != nil {
		return fmt.Errorf("print sessions: %w", err)
	}
	return nil
}
