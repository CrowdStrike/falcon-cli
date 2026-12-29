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

package maintenancetoken

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/maintenancetoken"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

const (
	defaultMaxDevices = int64(100)
	// maxQueryLimit is the largest page QueryDevicesByFilter accepts.
	maxQueryLimit = int64(5000)
)

// ErrNoTarget is returned when none of --device-id, --bulk, or --filter is given.
var ErrNoTarget = errors.New("specify one of --device-id, --bulk, or --filter")

// ErrConflictingTargets is returned when more than one of --device-id, --bulk,
// and --filter is given.
var ErrConflictingTargets = errors.New("--device-id, --bulk, and --filter are mutually exclusive")

// ErrNoAuditMessage is returned when --audit-message is missing or blank.
var ErrNoAuditMessage = errors.New("--audit-message is required: it is recorded in the Falcon audit log with each reveal")

type getOptions struct {
	Factory *factory.Factory

	DeviceIDs    []string
	Bulk         bool
	Filter       string
	MaxDevices   int64
	AuditMessage string
	Output       string
	Table        cmdutil.TableFormattingOptions
}

// NewCmdGet represents the maintenance-token get command.
func NewCmdGet(f *factory.Factory) *cobra.Command {
	opts := &getOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "get",
		Short: "Reveal maintenance tokens for hosts or the bulk token",
		Annotations: cmdutil.Annotations(
			falcon.ScopeSensorUpdatePoliciesWrite,
			falcon.ScopeHostsRead.With("--filter"),
		),
		Long: templates.LongDesc(`
            Reveal sensor maintenance (uninstall) tokens.

            Choose exactly one target:

            * --device-id reveals the token for one or more hosts (AIDs).
            * --bulk reveals the CID-wide bulk maintenance token, which works on
              every host in the CID. Store it with care.
            * --filter resolves hosts with a Hosts FQL filter, then reveals a
              token for each. The command refuses to run if the filter matches
              more than --max-devices hosts.

            --audit-message is required. Falcon records it in the audit log
            with each reveal, so say why you need the token (for example a
            ticket number).

            With table output and a single target (one --device-id, or --bulk),
            the command prints only the token so you can capture it in a script.
            Otherwise it prints a DEVICE_ID / TOKEN table (or CSV with
            --output csv), or the full records with --output json, jsonl, or toon.

            The token itself is never logged, but --verbose prints raw HTTP
            traffic, which includes the token.`),
		Example: templates.Examples(`
            # Reveal one host's token and capture it in a variable
            TOKEN=$(falcon maintenance-token get --device-id <aid> --audit-message "INC-1234 reinstall")

            # Reveal tokens for several hosts
            falcon maintenance-token get --device-id <aid1>,<aid2> --audit-message "CHG-42 upgrade"

            # Reveal the bulk maintenance token
            falcon maintenance-token get --bulk --audit-message "CHG-42 fleet upgrade"

            # Reveal tokens for every Windows host in a host group, as JSON
            falcon maintenance-token get --filter "platform_name:'Windows'+groups:'<group-id>'" \
              --audit-message "CHG-42 upgrade" --output json
        `),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runGet(cmd.Context(), opts)
		},
	}

	cmd.Flags().StringSliceVar(&opts.DeviceIDs, "device-id", nil, "One or more host IDs (AIDs) (repeat flag or comma-separated)")
	cmd.Flags().BoolVar(&opts.Bulk, "bulk", false, "Reveal the CID-wide bulk maintenance token")
	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmd.Flags().Lookup("filter").Usage = "Hosts FQL filter that selects the hosts (e.g. \"hostname:'web-01'\")"
	cmd.Flags().Int64Var(&opts.MaxDevices, "max-devices", defaultMaxDevices, fmt.Sprintf("With --filter, the most hosts to reveal tokens for (1-%d)", maxQueryLimit))
	cmd.Flags().StringVar(&opts.AuditMessage, "audit-message", "", "Reason for the reveal, recorded in the Falcon audit log (required)")
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, tokenHeaders)

	return cmd
}

// validate checks the flag combination and normalizes DeviceIDs (trimmed,
// blanks dropped, duplicates removed, order kept).
func (o *getOptions) validate() error {
	o.DeviceIDs = dedupe(o.DeviceIDs)

	targets := 0
	if len(o.DeviceIDs) > 0 {
		targets++
	}
	if o.Bulk {
		targets++
	}
	if o.Filter != "" {
		targets++
	}
	switch {
	case targets == 0:
		return ErrNoTarget
	case targets > 1:
		return ErrConflictingTargets
	}

	if strings.TrimSpace(o.AuditMessage) == "" {
		return ErrNoAuditMessage
	}

	if o.Filter != "" && (o.MaxDevices < 1 || o.MaxDevices > maxQueryLimit) {
		return fmt.Errorf("--max-devices must be between 1 and %d, got %d", maxQueryLimit, o.MaxDevices)
	}
	return nil
}

func dedupe(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func runGet(ctx context.Context, opts *getOptions) error {
	if err := opts.validate(); err != nil {
		return err
	}

	c, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	ids := opts.DeviceIDs
	switch {
	case opts.Bulk:
		ids = []string{maintenancetoken.BulkDeviceID}
	case opts.Filter != "":
		ids, err = resolveDeviceIDs(ctx, c, opts.Filter, opts.MaxDevices)
		if err != nil {
			return err
		}
	}

	tokens := make([]*models.UninstallTokenUninstallTokenV1, 0, len(ids))
	for _, id := range ids {
		tok, err := maintenancetoken.Reveal(ctx, c, id, opts.AuditMessage)
		if err != nil {
			return err
		}
		tokens = append(tokens, tok)
	}

	out := opts.Factory.IOStreams.Out
	format := output.Format(opts.Output)
	singleTarget := opts.Filter == "" && len(tokens) == 1
	if singleTarget && (format == output.FormatTable || format == "") {
		_, err := fmt.Fprintln(out, falcon.Deref(tokens[0].UninstallToken))
		return err
	}

	def := &output.TableDefinition{
		Headers: tokenHeaders,
		RowFunc: func(item any) []string {
			t, ok := item.(*models.UninstallTokenUninstallTokenV1)
			if !ok || t == nil {
				return []string{"", ""}
			}
			return []string{falcon.Deref(t.DeviceID), falcon.Deref(t.UninstallToken)}
		},
	}
	return output.NewPrinter(format, def, opts.Table.ToOutputTableOptions()).Print(out, tokens)
}

// resolveDeviceIDs returns the host IDs matching filter. It fails rather than
// silently truncating when more than maxDevices hosts match.
func resolveDeviceIDs(ctx context.Context, c *client.CrowdStrikeAPISpecification, filter string, maxDevices int64) ([]string, error) {
	ids, total, err := hosts.QueryIDs(ctx, c, filter, maxDevices)
	if err != nil {
		return nil, err
	}
	if total > int64(len(ids)) {
		return nil, fmt.Errorf("filter matched %d hosts, more than --max-devices %d; narrow the filter or raise --max-devices", total, maxDevices)
	}
	return ids, nil
}

// tokenHeaders are the columns of the token table.
var tokenHeaders = []string{"DEVICE_ID", "TOKEN"}
