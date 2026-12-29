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

package hosts

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// previewNames is how many hostnames the confirmation preview lists.
const previewNames = 5

// Per-host outcomes reported in the RESULT column.
const (
	resultAccepted = "accepted"
	resultFailed   = "failed"
	resultSkipped  = "skipped"
	resultDryRun   = "dry run"
)

// errAborted is returned when the user declines the confirmation prompt.
var errAborted = cmdutil.CancelErrorf("aborted: no hosts were changed")

// containmentAction describes one direction of the containment toggle.
type containmentAction struct {
	// use is the subcommand name.
	use string
	// apiName is the hosts.PerformAction action name.
	apiName string
	// verb completes "refusing to ... N hosts" and "... N hosts?".
	verb string
	// outcome completes "N hosts will ...".
	outcome string
}

var (
	containAction = containmentAction{
		use:     "contain",
		apiName: hosts.ActionContain,
		verb:    "contain",
		outcome: "be network contained",
	}
	uncontainAction = containmentAction{
		use:     "uncontain",
		apiName: hosts.ActionLiftContainment,
		verb:    "lift containment on",
		outcome: "have network containment lifted",
	}
)

type containmentOptions struct {
	Factory *factory.Factory

	IDs    []string
	Filter string
	Write  cmdutil.WriteOptions
	Output string
	Table  cmdutil.TableFormattingOptions
}

// NewCmdContain represents the hosts contain command.
func NewCmdContain(f *factory.Factory) *cobra.Command {
	cmd := newContainmentCmd(f, containAction)
	cmd.Short = "Network contain hosts"
	cmd.Long = templates.LongDesc(`
        Network contain one or more hosts, selected by device ID or by an FQL
        filter. Give the device IDs as arguments, or give "-" to read them from
        stdin, one per line; IDs from stdin need --yes.

        A contained host can only talk to the CrowdStrike cloud and the IPs
        allowed by its containment policy. Because this cuts hosts off the
        network, the command shows how many hosts match and asks for
        confirmation. Pass --yes to skip the prompt; without it the command
        refuses to run when it cannot prompt (no terminal, or
        FALCON_DISABLE_PROMPT=true). Use --dry-run to list the hosts without
        changing anything.

        Requests are sent in batches of 100 hosts. The API accepts the request
        and the sensor applies it when it next checks in; the host status moves
        to "containment_pending" and then "contained". If any host is not accepted, the
        command exits non-zero and reports how many succeeded.`)
	cmd.Example = templates.Examples(`
        # Contain a host, with a confirmation prompt
        falcon hosts contain 4f1a7c2e9b3d4e5f8a6b0c1d2e3f4a5b

        # Preview which hosts a filter would contain
        falcon hosts contain --filter "platform_name:'Windows'+tags:'FalconGroupingTags/finance'" --dry-run

        # Contain every matching host without prompting (for scripts)
        falcon hosts contain --filter "tags:'FalconGroupingTags/compromised'" --yes

        # Contain the hosts in a file of device IDs, one per line
        falcon hosts contain - --yes < device-ids.txt
    `)
	return cmd
}

// NewCmdUncontain represents the hosts uncontain command.
func NewCmdUncontain(f *factory.Factory) *cobra.Command {
	cmd := newContainmentCmd(f, uncontainAction)
	cmd.Short = "Lift network containment from hosts"
	cmd.Long = templates.LongDesc(`
        Lift network containment from one or more hosts, selected by device ID
        or by an FQL filter. Give the device IDs as arguments, or give "-" to
        read them from stdin, one per line; IDs from stdin need --yes.

        The command shows how many hosts match and asks for confirmation. Pass
        --yes to skip the prompt; without it the command refuses to run when it
        cannot prompt. Use --dry-run to list the hosts without changing anything.

        Requests are sent in batches of 100 hosts. If any host is not accepted, the
        command exits non-zero and reports how many succeeded.`)
	cmd.Example = templates.Examples(`
        # Lift containment from a host
        falcon hosts uncontain 4f1a7c2e9b3d4e5f8a6b0c1d2e3f4a5b

        # Lift containment from every contained host with a tag
        falcon hosts uncontain --filter "status:'contained'+tags:'FalconGroupingTags/incident-42'" --yes
    `)
	return cmd
}

func newContainmentCmd(f *factory.Factory, action containmentAction) *cobra.Command {
	opts := &containmentOptions{Factory: f}

	cmd := &cobra.Command{
		Use: action.use + " [<device-id>... | -]",
		Annotations: cmdutil.Annotations(
			falcon.ScopeHostsRead,
			falcon.ScopeHostsWrite,
		),
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				ids, err := cmdutil.ReadIDs(args, f.IOStreams.In, "device IDs")
				if err != nil {
					return err
				}
				opts.IDs = ids
			}
			return runContainment(cmd.Context(), opts, action)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmdutil.AddWriteFlags(cmd, &opts.Write)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, actionResultTableDef)

	return cmd
}

// target is a host selected for a containment action.
type target struct {
	ID       string
	Hostname string
	Status   string
}

// actionResult is the per-host outcome printed by contain and uncontain.
// Status is the host status before the action.
type actionResult struct {
	DeviceID string `json:"device_id"`
	Hostname string `json:"hostname"`
	Status   string `json:"status"`
	Result   string `json:"result"`
	Error    string `json:"error,omitempty"`
}

func (t target) result(outcome, msg string) actionResult {
	return actionResult{DeviceID: t.ID, Hostname: t.Hostname, Status: t.Status, Result: outcome, Error: msg}
}

var actionResultHeaders = []string{"HOSTNAME", "STATUS", "RESULT", "ERROR", "DEVICE_ID"}

var actionResultTableDef = &output.TableDefinition{
	Headers: actionResultHeaders,
	ID:      "DEVICE_ID",
	RowFunc: func(item any) []string {
		r, ok := item.(actionResult)
		if !ok {
			return make([]string, len(actionResultHeaders))
		}
		return []string{r.Hostname, r.Status, r.Result, r.Error, r.DeviceID}
	},
}

func runContainment(ctx context.Context, opts *containmentOptions, action containmentAction) error {
	ids := opts.IDs
	if err := validateSelection(ids, opts.Filter); err != nil {
		return err
	}

	falconClient, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	var targets []target
	var notFound []string
	if opts.Filter != "" {
		targets, err = queryTargets(ctx, falconClient, opts.Filter)
	} else {
		targets, notFound, err = lookupTargets(ctx, falconClient, ids)
	}
	if err != nil {
		return err
	}

	errOut := opts.Factory.IOStreams.ErrOut
	skipped := make([]actionResult, 0, len(notFound))
	for _, id := range notFound {
		skipped = append(skipped, target{ID: id}.result(resultSkipped, "host not found"))
	}

	if len(targets) == 0 {
		if len(skipped) > 0 {
			if err := opts.print(skipped); err != nil {
				return err
			}
			return fmt.Errorf("none of the %d device IDs matched a host; nothing was changed", len(skipped))
		}
		fmt.Fprintln(errOut, "No hosts match the filter; nothing to do.")
		return nil
	}

	fmt.Fprintln(errOut, preview(action, targets))
	if len(notFound) > 0 {
		fmt.Fprintf(errOut, "Not found, skipping: %s\n", strings.Join(notFound, ", "))
	}

	if opts.Write.DryRun {
		results := make([]actionResult, 0, len(targets)+len(skipped))
		for _, t := range targets {
			results = append(results, t.result(resultDryRun, ""))
		}
		return opts.print(append(results, skipped...))
	}

	if !opts.Write.Yes {
		if err := confirmAction(opts.Factory.IOStreams, action, len(targets)); err != nil {
			return err
		}
	}

	results, abortErr := performBatches(targets, newSubmitter(ctx, falconClient, action))
	if abortErr != nil && countAccepted(results) == 0 {
		// Nothing changed, so the API error alone is the clearest report.
		return abortErr
	}

	results = append(results, skipped...)
	if err := opts.print(results); err != nil {
		return err
	}
	return summarize(errOut, action, results, abortErr)
}

func (opts *containmentOptions) print(results []actionResult) error {
	printer := output.NewPrinter(output.Format(opts.Output), actionResultTableDef, opts.Table.ToOutputTableOptions())
	return printer.Print(opts.Factory.IOStreams.Out, results)
}

// validateSelection requires exactly one of device IDs or an FQL filter.
func validateSelection(ids []string, filter string) error {
	switch {
	case len(ids) > 0 && filter != "":
		return cmdutil.FlagErrorf("specify device IDs or --filter, not both")
	case len(ids) == 0 && filter == "":
		return cmdutil.FlagErrorf("specify at least one device ID, \"-\" to read them from stdin, or --filter")
	}
	return nil
}

// queryTargets returns every host matching filter, once each.
func queryTargets(ctx context.Context, falconClient *client.CrowdStrikeAPISpecification, filter string) ([]target, error) {
	devices, err := hosts.ListAll(ctx, falconClient, filter)
	if err != nil {
		return nil, err
	}

	var targets []target
	seen := map[string]struct{}{}
	for _, d := range devices {
		t, ok := targetFromDevice(d)
		if !ok {
			continue
		}
		key := strings.ToLower(t.ID)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, t)
	}
	return targets, nil
}

// lookupTargets fetches the requested hosts so the preview can show
// hostnames. IDs with no host record are returned separately and are not
// acted on.
func lookupTargets(ctx context.Context, falconClient *client.CrowdStrikeAPISpecification, ids []string) ([]target, []string, error) {
	devices, err := hosts.Get(ctx, falconClient, ids)
	if err != nil {
		return nil, nil, err
	}
	found := make(map[string]target, len(devices))
	for _, d := range devices {
		if t, ok := targetFromDevice(d); ok {
			found[strings.ToLower(t.ID)] = t
		}
	}

	var targets []target
	var notFound []string
	for _, id := range ids {
		if t, ok := found[strings.ToLower(id)]; ok {
			targets = append(targets, t)
		} else {
			notFound = append(notFound, id)
		}
	}
	return targets, notFound, nil
}

func targetFromDevice(d *models.DeviceapiDeviceSwagger) (target, bool) {
	if d == nil || falcon.Deref(d.DeviceID) == "" {
		return target{}, false
	}
	return target{ID: *d.DeviceID, Hostname: d.Hostname, Status: d.Status}, true
}

// preview summarizes the hosts about to change, listing the first few names.
func preview(action containmentAction, targets []target) string {
	names := make([]string, 0, previewNames)
	for _, t := range targets[:min(previewNames, len(targets))] {
		name := t.Hostname
		if name == "" {
			name = t.ID
		}
		names = append(names, name)
	}
	list := strings.Join(names, ", ")
	if extra := len(targets) - len(names); extra > 0 {
		list += fmt.Sprintf(" and %d more", extra)
	}
	return fmt.Sprintf("%d %s will %s: %s", len(targets), hostNoun(len(targets)), action.outcome, list)
}

// confirmAction asks the user to approve the action, refusing outright when
// no prompt is possible.
func confirmAction(ios *iostreams.IOStreams, action containmentAction, n int) error {
	if !ios.CanPrompt() {
		return fmt.Errorf("refusing to %s %d %s without confirmation: the terminal is not interactive "+
			"(or FALCON_DISABLE_PROMPT is set); re-run with --yes to proceed", action.verb, n, hostNoun(n))
	}
	question := fmt.Sprintf("%s %d %s? [y/N]: ", capitalize(action.verb), n, hostNoun(n))
	ok, err := cmdutil.Confirm(ios.In, ios.ErrOut, question)
	if err != nil {
		return err
	}
	if !ok {
		return errAborted
	}
	return nil
}

// submitFunc sends one batch of device IDs to the action API. On failure it
// also returns the per-host payload when the API included one.
type submitFunc func(ids []string) (*models.MsaReplyAffectedEntities, error)

func newSubmitter(ctx context.Context, falconClient *client.CrowdStrikeAPISpecification, action containmentAction) submitFunc {
	return func(ids []string) (*models.MsaReplyAffectedEntities, error) {
		return hosts.PerformAction(ctx, falconClient, action.apiName, ids)
	}
}

// performBatches submits targets in batches of hosts.MaxActionIDs and returns one
// result per target, in order. An error with no per-host payload (auth, rate
// limit, network) stops the run: that batch and the rest are marked failed
// and the error is returned.
func performBatches(targets []target, submit submitFunc) ([]actionResult, error) {
	results := make([]actionResult, 0, len(targets))
	for start := 0; start < len(targets); start += hosts.MaxActionIDs {
		batch := targets[start:min(start+hosts.MaxActionIDs, len(targets))]
		ids := make([]string, len(batch))
		for i, t := range batch {
			ids[i] = t.ID
		}

		payload, err := submit(ids)
		if err != nil && payload == nil {
			msg := falcon.FirstLine(err.Error())
			for _, t := range batch {
				results = append(results, t.result(resultFailed, msg))
			}
			for _, t := range targets[start+len(batch):] {
				results = append(results, t.result(resultFailed, "not attempted: "+msg))
			}
			return results, err
		}
		results = append(results, batchResults(batch, payload, err)...)
	}
	return results, nil
}

// batchResults maps one PerformActionV2 response onto its batch. Hosts named
// in an error fail and hosts listed in resources succeed. A successful call
// that lists no resources and no unattributed errors counts as success for
// every host not named in an error; anything else unlisted is a failure.
func batchResults(batch []target, payload *models.MsaReplyAffectedEntities, callErr error) []actionResult {
	if payload == nil {
		payload = &models.MsaReplyAffectedEntities{}
	}

	accepted := map[string]struct{}{}
	for _, r := range payload.Resources {
		if r != nil && r.ID != nil {
			accepted[strings.ToLower(*r.ID)] = struct{}{}
		}
	}
	hostErrors, unmatched := attributeErrors(batch, payload.Errors)

	fallback := "not acknowledged by the API"
	if callErr != nil {
		fallback = falcon.FirstLine(callErr.Error())
	}
	if len(unmatched) > 0 {
		fallback = strings.Join(unmatched, "; ")
	}

	assumeAccepted := len(accepted) == 0 && callErr == nil && len(unmatched) == 0
	results := make([]actionResult, 0, len(batch))
	for _, t := range batch {
		key := strings.ToLower(t.ID)
		_, ok := accepted[key]
		switch {
		case hostErrors[key] != "":
			results = append(results, t.result(resultFailed, hostErrors[key]))
		case ok, assumeAccepted:
			results = append(results, t.result(resultAccepted, ""))
		default:
			results = append(results, t.result(resultFailed, fallback))
		}
	}
	return results
}

// attributeErrors assigns API errors to hosts in the batch by the error's id
// field, or by the device ID appearing in the message (for example "Device
// <id> is already contained"). Errors naming no host are returned as
// unmatched messages.
func attributeErrors(batch []target, apiErrors []*models.MsaAPIError) (map[string]string, []string) {
	byHost := map[string]string{}
	var unmatched []string
	for _, e := range apiErrors {
		if e == nil {
			continue
		}
		msg := falcon.Deref(e.Message)
		if code := falcon.Deref(e.Code); code != 0 {
			msg = fmt.Sprintf("%s (code %d)", msg, code)
		}
		matched := false
		for _, t := range batch {
			key := strings.ToLower(t.ID)
			if strings.EqualFold(e.ID, t.ID) || strings.Contains(strings.ToLower(falcon.Deref(e.Message)), key) {
				byHost[key] = msg
				matched = true
				break
			}
		}
		if !matched {
			unmatched = append(unmatched, msg)
		}
	}
	return byHost, unmatched
}

// summarize reports the outcome on w and returns an error naming the
// success count when any host failed or was skipped.
func summarize(w io.Writer, action containmentAction, results []actionResult, abortErr error) error {
	accepted := countAccepted(results)
	notChanged := len(results) - accepted
	if notChanged == 0 {
		fmt.Fprintf(w, "\nRequest accepted for %d %s. The change applies when each sensor next checks in.\n",
			accepted, hostNoun(accepted))
		return nil
	}
	err := fmt.Errorf("%s: %d of %d %s accepted, %d not changed (see the RESULT column)",
		action.use, accepted, len(results), hostNoun(len(results)), notChanged)
	if abortErr != nil {
		return fmt.Errorf("%w: %w", err, abortErr)
	}
	return err
}

func countAccepted(results []actionResult) int {
	n := 0
	for _, r := range results {
		if r.Result == resultAccepted {
			n++
		}
	}
	return n
}

func hostNoun(n int) string {
	if n == 1 {
		return "host"
	}
	return "hosts"
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
