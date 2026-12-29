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
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
	falconrtr "github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

const (
	// maxBatchHosts is the most hosts one RTR batch session can hold. It is
	// also the page size of the hosts endpoint, so one page covers a batch.
	maxBatchHosts = int(hosts.MaxListLimit)
	// minTimeout and maxTimeout bound --timeout; 5 minutes is the RTR API maximum.
	minTimeout = time.Second
	maxTimeout = 5 * time.Minute
	// maxDeadlineGrace caps the extra time the CLI waits past --timeout for
	// the API to return the partial results it collected.
	maxDeadlineGrace = 10 * time.Second
)

// Host result statuses. error means the CLI or the API could not run the
// command on the host; failed means the command ran and wrote to stderr.
const (
	statusComplete   = "complete"
	statusFailed     = "failed"
	statusIncomplete = "incomplete"
	statusQueued     = "queued"
	statusError      = "error"
)

type runOptions struct {
	Factory *factory.Factory

	Hosts        []string
	Filter       string
	Command      string
	Level        string
	Timeout      time.Duration
	QueueOffline bool
	Write        cmdutil.WriteOptions
	Output       string
	Table        cmdutil.TableFormattingOptions
	Client       cmdutil.ClientFilterOptions
}

// NewCmdRun represents the rtr run command.
func NewCmdRun(f *factory.Factory) *cobra.Command {
	opts := &runOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "run [<device-id>... | -]",
		Short: "Run a Real Time Response command on one or more hosts",
		Annotations: cmdutil.Annotations(
			falcon.ScopeRTRRead,
			falcon.ScopeRTRWrite.With("--level active-responder"),
			falcon.ScopeRTRAdminWrite.With("--level admin"),
			falcon.ScopeHostsRead.With("--filter"),
		),
		Long: templates.LongDesc(`
			Run a Real Time Response (RTR) command on one or more hosts through a
			batch session, then print the result for each host.

			Select hosts by device ID, given as arguments or as "-" to read them
			from stdin one per line, or with an FQL host filter with --filter.
			The first word of --command is the RTR base command. --level selects the
			RTR permission level and its batch endpoint; the command must be allowed
			at that level.

			RTR commands run on real endpoints, so every run prints the command and
			the number of matched hosts and asks for confirmation. Pass --yes to
			skip the prompt; it is required when the terminal cannot prompt.
			--dry-run looks the hosts up, prints them, and runs nothing.

			Read-only mode (--read-only or FALCON_READ_ONLY) allows only
			--level read-only, or --dry-run. A read-only run still opens RTR
			sessions on the hosts, and with --queue-offline it queues the
			command to run on offline hosts when they come online.

			--timeout sets how long the RTR cloud waits for hosts to answer each
			request (session start, then command). Hosts that do not answer in time
			are reported as incomplete.

			STATUS is complete, failed (the command ran but wrote to stderr),
			incomplete, queued (offline host, with --queue-offline), or error (the
			command could not be run on the host). The command exits 0 only when
			every host is complete or queued. Otherwise it prints every result,
			then fails with a count of the hosts that did not complete.`) +
			"\n\n" + commandsHelp(),
		Example: templates.Examples(`
			# List a directory on one host, with a confirmation prompt
			falcon rtr run <device-id> --command "ls C:\Windows\Temp"

			# See which hosts a filter selects, and run nothing
			falcon rtr run --filter "platform_name:'Windows'+hostname:'web*'" --command "netstat" --dry-run

			# Run a read-only command on every Windows host that matches a filter
			falcon rtr run --filter "platform_name:'Windows'+hostname:'web*'" --command "netstat" --yes

			# Kill a process as an Active Responder
			falcon rtr run <device-id> <device-id> --level active-responder --command "kill 1234"

			# Run an inline PowerShell script as an RTR Administrator, full JSON output
			falcon rtr run <device-id> --level admin --command 'runscript -Raw=` + "```Get-Process```" + `' --output json

			# Queue the command for hosts that are offline
			falcon rtr run <device-id> --command "ps" --queue-offline
		`),
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				ids, err := cmdutil.ReadIDs(args, f.IOStreams.In, "device IDs")
				if err != nil {
					return err
				}
				opts.Hosts = ids
			}
			return runRun(cmd.Context(), opts)
		},
	}

	cmd.Flags().StringVar(&opts.Filter, "filter", "", "FQL host filter that selects the hosts (e.g. \"platform_name:'Windows'\")")
	cmd.Flags().StringVar(&opts.Command, "command", "", "RTR command line to run, e.g. \"ls C:\\Windows\"")
	cmd.Flags().StringVar(&opts.Level, "level", levelReadOnly.String(), "RTR permission level: read-only, active-responder or admin")
	_ = cmd.RegisterFlagCompletionFunc("level", cobra.FixedCompletions([]string{levelReadOnly.String(), levelActiveResponder.String(), levelAdmin.String()}, cobra.ShellCompDirectiveNoFileComp))
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", 30*time.Second, "How long to wait for hosts to answer each RTR request (1s to 5m)")
	cmd.Flags().BoolVar(&opts.QueueOffline, "queue-offline", false, "Queue the session and command for hosts that are offline")
	cmdutil.AddWriteFlags(cmd, &opts.Write)
	// Read-only mode allows the read-only level: its commands read the host
	// and don't change it, but the run still opens RTR sessions on the hosts,
	// and --queue-offline queues the command to run later.
	cmdutil.ReadOnlyIf(cmd, "level", levelReadOnly.String())
	_ = cmd.MarkFlagRequired("command")

	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, runTableDef)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client, runTableDef)

	return cmd
}

// target is a host the command will run on.
type target struct {
	DeviceID string
	Hostname string
}

// hostResult is the outcome of the run on one host.
type hostResult struct {
	DeviceID      string   `json:"device_id"`
	Hostname      string   `json:"hostname,omitempty"`
	SessionID     string   `json:"session_id,omitempty"`
	Status        string   `json:"status"`
	Complete      bool     `json:"complete"`
	OfflineQueued bool     `json:"offline_queued"`
	Stdout        string   `json:"stdout"`
	Stderr        string   `json:"stderr"`
	Errors        []string `json:"errors,omitempty"`

	// responded is set when the host appears in the command response.
	responded bool
}

var runTableDef = &output.TableDefinition{
	Headers: []string{"HOSTNAME", "STATUS", "STDOUT", "STDERR", "DEVICE_ID"},
	ID:      "DEVICE_ID",
	RowFunc: func(item any) []string {
		r, ok := item.(*hostResult)
		if !ok || r == nil {
			return []string{"", "", "", "", ""}
		}
		stderr := r.Stderr
		if len(r.Errors) > 0 {
			stderr = strings.TrimSpace(strings.Join(r.Errors, "; ") + " " + stderr)
		}
		return []string{r.Hostname, r.Status, flatten(r.Stdout), flatten(stderr), r.DeviceID}
	},
}

func runRun(ctx context.Context, opts *runOptions) error {
	lvl, err := parseLevel(opts.Level)
	if err != nil {
		return err
	}
	rc, err := parseCommand(opts.Command)
	if err != nil {
		return err
	}
	if err := checkLevel(rc, lvl); err != nil {
		return err
	}
	if err := validateTimeout(opts.Timeout); err != nil {
		return err
	}
	if err := cmdutil.ValidateFQLFilter(opts.Filter); err != nil {
		return err
	}
	switch {
	case len(opts.Hosts) > 0 && opts.Filter != "":
		return cmdutil.FlagErrorf("specify device IDs or --filter, not both")
	case len(opts.Hosts) == 0 && opts.Filter == "":
		return cmdutil.FlagErrorf("specify at least one device ID, \"-\" to read them from stdin, or --filter")
	}

	// Every run needs a prompt or --yes. Refuse before any request, the host
	// query included, when the terminal can't prompt.
	if err := opts.Write.CheckCanConfirm(opts.Factory.IOStreams, "run an RTR command"); err != nil {
		return errConfirmationRequired
	}

	falconClient, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	targets, err := resolveTargets(ctx, falconClient, opts.Hosts, opts.Filter)
	if err != nil {
		return err
	}

	proceed, err := confirmRun(opts, rc, lvl, targets)
	if err != nil || !proceed {
		return err
	}

	results, err := runBatch(ctx, falconClient, batchRequest{
		Targets:      targets,
		Command:      rc,
		Level:        lvl,
		Timeout:      opts.Timeout,
		QueueOffline: opts.QueueOffline,
	})
	if err != nil {
		return err
	}

	printer := output.NewPrinter(output.Format(opts.Output), runTableDef, opts.Table.ToOutputTableOptions())
	shown := output.FilterAndSort(results, runTableDef, opts.Client.ToFilterOptions())
	if err := printer.Print(opts.Factory.IOStreams.Out, shown); err != nil {
		return err
	}

	return runOutcome(results)
}

// runOutcome returns nil when every host completed or was queued, and
// otherwise an error that counts the hosts by status. The error wraps
// cmdutil.ErrIncomplete when some hosts succeeded.
func runOutcome(results []*hostResult) error {
	counts := map[string]int{}
	for _, r := range results {
		counts[r.Status]++
	}
	ok := counts[statusComplete] + counts[statusQueued]
	if ok == len(results) {
		return nil
	}
	var parts []string
	for _, st := range []string{statusError, statusFailed, statusIncomplete} {
		if n := counts[st]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, st))
		}
	}
	detail := strings.Join(parts, ", ")
	if counts[statusError] == len(results) {
		return fmt.Errorf("RTR command could not be run on any of the %d host(s); see the STATUS and STDERR of each host", len(results))
	}
	if ok == 0 {
		return fmt.Errorf("RTR command did not complete on any of the %d host(s) (%s); see the STATUS and STDERR of each host", len(results), detail)
	}
	return fmt.Errorf("%w: RTR command completed on %d of %d host(s) (%s); see the STATUS and STDERR of each host",
		cmdutil.ErrIncomplete, ok, len(results), detail)
}

// validateTimeout checks --timeout against the limits of the RTR API.
func validateTimeout(d time.Duration) error {
	if d < minTimeout || d > maxTimeout {
		return fmt.Errorf("invalid --timeout %s: must be between %s and %s", d, minTimeout, maxTimeout)
	}
	return nil
}

// clientDeadline is how long the CLI waits for one RTR request. The API
// answers with partial results once its own timeout expires, so the CLI
// waits a little longer than that to receive them.
func clientDeadline(timeout time.Duration) time.Duration {
	return timeout + min(timeout/2, maxDeadlineGrace)
}

// confirmRun prints the number of matched hosts, then asks for approval
// unless --yes was given. With --dry-run it prints the hosts and the command
// to stdout instead, and reports that the run must not proceed.
func confirmRun(opts *runOptions, rc rtrCommand, lvl level, targets []target) (bool, error) {
	ios := opts.Factory.IOStreams
	fmt.Fprintf(ios.ErrOut, "Matched %d host(s).\n", len(targets))

	hosts := make([]string, len(targets))
	for i, t := range targets {
		hosts[i] = t.DeviceID
		if t.Hostname != "" {
			hosts[i] += " (" + t.Hostname + ")"
		}
	}
	proceed, err := opts.Write.Begin(ios, cmdutil.Plan{
		Action: fmt.Sprintf("run %q at level %s on %d host(s)", rc.CommandString, lvl, len(targets)),
		Fields: []cmdutil.PlanField{{Name: "hosts", Value: strings.Join(hosts, ", ")}},
	})
	if errors.Is(err, cmdutil.ErrAborted) {
		return false, errAborted
	}
	return proceed, err
}

// resolveTargets returns the hosts to run on, from --host IDs or an FQL filter.
func resolveTargets(ctx context.Context, falconClient *client.CrowdStrikeAPISpecification, hostIDs []string, filter string) ([]target, error) {
	if filter == "" {
		return targetsFromIDs(hostIDs)
	}

	res, err := hosts.List(ctx, falconClient, hosts.ListParams{
		Filter: filter,
		Limit:  int64(maxBatchHosts),
		Fields: "device_id,hostname",
	}, nil)
	if err != nil {
		return nil, err
	}
	if res.Total > int64(maxBatchHosts) {
		return nil, fmt.Errorf("--filter matches %d hosts; an RTR batch session holds at most %d, so narrow the filter", res.Total, maxBatchHosts)
	}

	var targets []target
	for _, d := range res.Devices {
		if d == nil || falcon.Deref(d.DeviceID) == "" {
			continue
		}
		targets = append(targets, target{DeviceID: *d.DeviceID, Hostname: d.Hostname})
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no hosts match --filter %q", filter)
	}
	return targets, nil
}

// targetsFromIDs trims and de-duplicates --host values, keeping their order.
func targetsFromIDs(ids []string) ([]target, error) {
	seen := make(map[string]bool, len(ids))
	var targets []target
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		targets = append(targets, target{DeviceID: id})
	}
	if len(targets) == 0 {
		return nil, errors.New("--host must contain at least one host ID")
	}
	if len(targets) > maxBatchHosts {
		return nil, fmt.Errorf("%d hosts given; an RTR batch session holds at most %d", len(targets), maxBatchHosts)
	}
	return targets, nil
}

// batchRequest describes one batch run.
type batchRequest struct {
	Targets      []target
	Command      rtrCommand
	Level        level
	Timeout      time.Duration
	QueueOffline bool
}

// runBatch starts a batch session on the targets and runs the command on
// every host that connected. It returns one result per target, in order.
func runBatch(ctx context.Context, falconClient *client.CrowdStrikeAPISpecification, req batchRequest) ([]*hostResult, error) {
	results := make([]*hostResult, len(req.Targets))
	byID := make(map[string]*hostResult, len(req.Targets))
	ids := make([]string, len(req.Targets))
	for i, t := range req.Targets {
		results[i] = &hostResult{DeviceID: t.DeviceID, Hostname: t.Hostname}
		byID[t.DeviceID] = results[i]
		ids[i] = t.DeviceID
	}

	batchID, sessions, err := initSession(ctx, falconClient, ids, req)
	if err != nil {
		return nil, err
	}

	var connected []string
	for _, id := range ids {
		s, ok := sessions[id]
		r := byID[id]
		if !ok {
			r.Errors = append(r.Errors, "no session was started for this host")
			continue
		}
		r.SessionID = falcon.Deref(s.SessionID)
		r.OfflineQueued = falcon.Deref(s.OfflineQueued)
		if msgs := falconrtr.ErrorMessages(s.Errors); len(msgs) > 0 {
			r.Errors = append(r.Errors, msgs...)
			continue
		}
		connected = append(connected, id)
	}

	if len(connected) > 0 {
		resources, err := executeCommand(ctx, falconClient, batchID, connected, req)
		if err != nil {
			return nil, err
		}
		applyCommandResults(byID, resources)
	}

	for _, id := range connected {
		if r := byID[id]; !r.responded && !r.OfflineQueued {
			r.Errors = append(r.Errors, "no response to the command")
		}
	}
	for _, r := range results {
		r.Status = resultStatus(r)
	}
	return results, nil
}

// initSession opens the batch session and returns its ID and the per-host
// session state.
func initSession(ctx context.Context, falconClient *client.CrowdStrikeAPISpecification, ids []string, req batchRequest) (string, map[string]falconrtr.HostSession, error) {
	ctx, cancel := context.WithTimeout(ctx, clientDeadline(req.Timeout))
	defer cancel()

	batchID, sessions, err := falconrtr.InitBatch(ctx, falconClient, falconrtr.InitBatchParams{
		HostIDs:      ids,
		Timeout:      req.Timeout,
		QueueOffline: req.QueueOffline,
	})
	if err != nil {
		return "", nil, callError(err, "BatchInitSessions", req.Timeout)
	}
	return batchID, sessions, nil
}

// executeCommand sends the command to the batch endpoint of the selected level.
func executeCommand(ctx context.Context, falconClient *client.CrowdStrikeAPISpecification, batchID string, hostIDs []string, req batchRequest) (map[string]falconrtr.HostSession, error) {
	ctx, cancel := context.WithTimeout(ctx, clientDeadline(req.Timeout))
	defer cancel()

	resources, err := falconrtr.Execute(ctx, falconClient, falconrtr.ExecuteParams{
		BatchID:       batchID,
		HostIDs:       hostIDs,
		Level:         req.Level,
		BaseCommand:   req.Command.Base,
		CommandString: req.Command.CommandString,
		Timeout:       req.Timeout,
		// Persisting the command is what queues it for offline hosts.
		Persist: req.QueueOffline,
	})
	if err != nil {
		return nil, callError(err, req.Level.Operation(), req.Timeout)
	}
	return resources, nil
}

// applyCommandResults copies the per-host command output into the results.
func applyCommandResults(byID map[string]*hostResult, resources map[string]falconrtr.HostSession) {
	for id, s := range resources {
		if aid := falcon.Deref(s.Aid); aid != "" {
			id = aid
		}
		r, ok := byID[id]
		if !ok {
			continue
		}
		r.responded = true
		r.Complete = falcon.Deref(s.Complete)
		r.OfflineQueued = r.OfflineQueued || falcon.Deref(s.OfflineQueued)
		r.Stdout = falcon.Deref(s.Stdout)
		r.Stderr = falcon.Deref(s.Stderr)
		if sid := falcon.Deref(s.SessionID); sid != "" {
			r.SessionID = sid
		}
		r.Errors = append(r.Errors, falconrtr.ErrorMessages(s.Errors)...)
	}
}

// resultStatus summarizes a host result in one word.
func resultStatus(r *hostResult) string {
	switch {
	case len(r.Errors) > 0:
		return statusError
	case r.Complete && strings.TrimSpace(r.Stderr) != "":
		return statusFailed
	case r.Complete:
		return statusComplete
	case r.OfflineQueued:
		return statusQueued
	default:
		return statusIncomplete
	}
}

// callError adds a clear hint to an RTR call error when the CLI gave up
// waiting. The error is already wrapped by falcon.HandleAPIError.
func callError(err error, op string, timeout time.Duration) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: no response from the Falcon API within %s (--timeout %s): %w",
			op, clientDeadline(timeout), timeout, err)
	}
	return err
}

// flatten collapses all whitespace, including newlines, to single spaces so
// multi-line command output fits on one table row.
func flatten(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
