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

package alerts

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// Per-alert outcomes reported in the RESULT column.
const (
	resultUpdated      = "updated"
	resultFailed       = "failed"
	resultNotFound     = "not found"
	resultNotAttempted = "not attempted"
	resultDryRun       = "dry run"
)

// errUpdateAborted is returned when the user declines the prompt.
var errUpdateAborted = cmdutil.CancelErrorf("aborted: no alerts were changed")

type updateOptions struct {
	Factory *factory.Factory

	status          string
	assign          string
	unassign        bool
	addTags         []string
	removeTags      []string
	removeTagPrefix string
	comment         string
	showInUI        bool
	write           cmdutil.WriteOptions
	output          string
	table           cmdutil.TableFormattingOptions
}

// NewCmdUpdate represents the alerts update command.
func NewCmdUpdate(f *factory.Factory) *cobra.Command {
	opts := &updateOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "update <composite-id>... | -",
		Short: "Change the status, assignee, tags or comments of alerts",
		Annotations: cmdutil.Annotations(
			falcon.ScopeAlertsRead,
			falcon.ScopeAlertsWrite,
		),
		Long: templates.LongDesc(`
			Change one or more alerts. Give the IDs as arguments, or give "-"
			to read them from stdin, one per line.

			The command looks every alert up first and leaves out IDs that
			match no alert. It then shows the change and asks for confirmation.
			Pass --yes to skip the prompt; without it the command refuses to run
			when it cannot prompt (no terminal, IDs on stdin, or
			FALCON_DISABLE_PROMPT=true).

			--dry-run looks the alerts up and prints them, with the changes on
			stderr, and changes nothing. The API does not see the changes, so
			a dry run cannot catch a value the API would reject, such as an
			unknown user for --assign.

			All the changes are sent together in one request for each 1,000
			alerts. The table shows the result for each alert. If any alert is
			not updated, the command exits non-zero.`),
		Example: templates.Examples(`
			# Close an alert with a comment
			falcon alerts update <composite-id> --status closed --comment "False positive: lab host"

			# Check a change before you make it
			falcon alerts update <composite-id> --add-tag triage --dry-run
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := cmdutil.ReadIDs(args, f.IOStreams.In, "alert IDs")
			if err != nil {
				return err
			}
			p := opts.params(cmd)
			if err := p.Validate(); err != nil {
				return err
			}
			return runUpdate(cmd.Context(), opts, dedupe(ids), p)
		},
	}

	cmd.Flags().StringVar(&opts.status, "status", "", "New status: new, in_progress, reopened or closed")
	cmd.Flags().StringVar(&opts.assign, "assign", "", "Assign to this user ID (email address)")
	cmd.Flags().BoolVar(&opts.unassign, "unassign", false, "Remove the assignee")
	cmd.Flags().StringSliceVar(&opts.addTags, "add-tag", nil, "Add tags (repeat or comma-separate)")
	cmd.Flags().StringSliceVar(&opts.removeTags, "remove-tag", nil, "Remove tags (repeat or comma-separate)")
	cmd.Flags().StringVar(&opts.removeTagPrefix, "remove-tag-prefix", "", "Remove every tag that starts with this prefix")
	cmd.Flags().StringVar(&opts.comment, "comment", "", "Add a comment (at most 1024 characters)")
	cmd.Flags().BoolVar(&opts.showInUI, "show-in-ui", true, "Show (true) or hide (false) the alerts in the Falcon console")
	cmdutil.AddWriteFlags(cmd, &opts.write)
	cmdutil.AddOutputFlag(cmd, &opts.output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.table, updateResultTable.Headers)
	cmd.MarkFlagsMutuallyExclusive("assign", "unassign")
	_ = cmd.RegisterFlagCompletionFunc("status", cobra.FixedCompletions(alerts.Statuses, cobra.ShellCompDirectiveNoFileComp))

	return cmd
}

// params converts the flags the user set into alerts.UpdateParams.
func (o *updateOptions) params(cmd *cobra.Command) alerts.UpdateParams {
	changed := cmd.Flags().Changed
	p := alerts.UpdateParams{
		Unassign:   o.unassign,
		AddTags:    o.addTags,
		RemoveTags: o.removeTags,
	}
	if changed("status") {
		status := o.status
		if s, err := cmdutil.Choice("status", o.status, alerts.Statuses); err == nil {
			status = s
		}
		p.Status = &status
	}
	if changed("assign") {
		p.AssignTo = &o.assign
	}
	if changed("remove-tag-prefix") {
		p.RemoveTagPrefix = &o.removeTagPrefix
	}
	if changed("comment") {
		p.Comment = &o.comment
	}
	if changed("show-in-ui") {
		p.ShowInUI = &o.showInUI
	}
	return p
}

// updateResult is the outcome for one alert, printed by update. Status is
// the alert status before the change.
type updateResult struct {
	CompositeID string `json:"composite_id"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	Result      string `json:"result"`
	Error       string `json:"error,omitempty"`
}

var updateResultHeaders = []string{"NAME", "STATUS", "RESULT", "ERROR", "ID"}

var updateResultTable = &output.TableDefinition{
	Headers:    updateResultHeaders,
	NoTruncate: []string{"ID"},
	RowFunc: func(item any) []string {
		r, ok := item.(updateResult)
		if !ok {
			return make([]string, len(updateResultHeaders))
		}
		return []string{r.Name, r.Status, r.Result, r.Error, r.CompositeID}
	},
}

func runUpdate(ctx context.Context, opts *updateOptions, ids []string, p alerts.UpdateParams) error {
	ios := opts.Factory.IOStreams
	// Refuse before any request when the run will need a prompt that can't
	// happen. The count is an upper bound: the lookup can only shrink it.
	if err := opts.write.CheckCanConfirm(ios, "update "+cmdutil.Count(len(ids), "alert", "alerts")); err != nil {
		return err
	}

	c, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}
	// Look up every alert, hidden ones too: update acts on any ID it is given.
	found, err := alerts.Get(ctx, c, ids, true)
	if err != nil {
		return err
	}
	targets, notFound := matchAlerts(ids, found)

	if len(targets) == 0 {
		if err := opts.print(notFoundResults(notFound)); err != nil {
			return err
		}
		return fmt.Errorf("none of the %d IDs matched an alert; nothing was changed", len(ids))
	}

	fmt.Fprintf(ios.ErrOut, "%d %s will change: %s\n", len(targets), alertNoun(len(targets)), describeActions(p))
	if len(notFound) > 0 {
		fmt.Fprintf(ios.ErrOut, "Not found, skipping %d %s\n", len(notFound), idNoun(len(notFound)))
	}

	if opts.write.DryRun {
		results := make([]updateResult, 0, len(targets)+len(notFound))
		for _, a := range targets {
			results = append(results, resultFor(a, resultDryRun, ""))
		}
		return opts.print(append(results, notFoundResults(notFound)...))
	}

	if !opts.write.Yes {
		prompt := fmt.Sprintf("Update %d %s? [y/N]: ", len(targets), alertNoun(len(targets)))
		ok, err := cmdutil.Confirm(ios.In, ios.ErrOut, prompt)
		if err != nil {
			return err
		}
		if !ok {
			return errUpdateAborted
		}
	}

	results, abortErr := updateBatches(targets, func(batch []string) error {
		_, err := alerts.Update(ctx, c, batch, p)
		return err
	})
	if abortErr != nil && countResult(results, resultUpdated) == 0 {
		// Nothing changed, so the API error alone is the clearest report.
		return abortErr
	}
	results = append(results, notFoundResults(notFound)...)
	if err := opts.print(results); err != nil {
		return err
	}
	return summarizeUpdate(ios.ErrOut, results, abortErr)
}

// updateBatches sends targets to update in batches of
// alerts.MaxIDsPerRequest, one at a time, and returns one result per
// target. The update API reports only a count, so a batch that succeeds
// marks each of its alerts updated. The first failed batch stops the run:
// its alerts are marked failed, the rest not attempted, and the error is
// returned.
func updateBatches(targets []*models.DetectsAlert, update func(ids []string) error) ([]updateResult, error) {
	results := make([]updateResult, 0, len(targets))
	for start := 0; start < len(targets); start += alerts.MaxIDsPerRequest {
		batch := targets[start:min(start+alerts.MaxIDsPerRequest, len(targets))]
		ids := make([]string, len(batch))
		for i, a := range batch {
			ids[i] = falcon.Deref(a.CompositeID)
		}
		if err := update(ids); err != nil {
			msg := falcon.FirstLine(err.Error())
			for _, a := range batch {
				results = append(results, resultFor(a, resultFailed, msg))
			}
			for _, a := range targets[start+len(batch):] {
				results = append(results, resultFor(a, resultNotAttempted, ""))
			}
			return results, err
		}
		for _, a := range batch {
			results = append(results, resultFor(a, resultUpdated, ""))
		}
	}
	return results, nil
}

// summarizeUpdate reports the outcome on w and returns an error that names
// the success count when any alert was not updated.
func summarizeUpdate(w io.Writer, results []updateResult, abortErr error) error {
	updated := countResult(results, resultUpdated)
	if updated == len(results) {
		fmt.Fprintf(w, "Updated %d %s.\n", updated, alertNoun(updated))
		return nil
	}
	err := fmt.Errorf("update: %d of %d %s updated, %d not changed (see the RESULT column)",
		updated, len(results), alertNoun(len(results)), len(results)-updated)
	if abortErr != nil {
		return fmt.Errorf("%w: %w", err, abortErr)
	}
	// Every alert that exists was updated; only unknown IDs were left out.
	if updated+countResult(results, resultNotFound) == len(results) {
		return fmt.Errorf("%w: %w", cmdutil.ErrIncomplete, err)
	}
	return err
}

func (o *updateOptions) print(results []updateResult) error {
	out := o.Factory.IOStreams.Out
	return output.NewPrinter(output.Format(o.output), updateResultTable, o.table.ToOutputTableOptions()).Print(out, results)
}

// matchAlerts splits ids into the alerts the API returned, in the order of
// ids, and the IDs it did not know.
func matchAlerts(ids []string, found []*models.DetectsAlert) ([]*models.DetectsAlert, []string) {
	byID := make(map[string]*models.DetectsAlert, len(found))
	for _, a := range found {
		if a != nil && a.CompositeID != nil {
			byID[*a.CompositeID] = a
		}
	}
	var targets []*models.DetectsAlert
	var notFound []string
	for _, id := range ids {
		if a, ok := byID[id]; ok {
			targets = append(targets, a)
		} else {
			notFound = append(notFound, id)
		}
	}
	return targets, notFound
}

func resultFor(a *models.DetectsAlert, outcome, msg string) updateResult {
	return updateResult{
		CompositeID: falcon.Deref(a.CompositeID),
		Name:        alertName(a),
		Status:      falcon.Deref(a.Status),
		Result:      outcome,
		Error:       msg,
	}
}

func notFoundResults(ids []string) []updateResult {
	out := make([]updateResult, 0, len(ids))
	for _, id := range ids {
		out = append(out, updateResult{CompositeID: id, Result: resultNotFound})
	}
	return out
}

// describeActions lists the changes in p for the summary line, such as
// update_status=closed, append_comment="false positive".
func describeActions(p alerts.UpdateParams) string {
	actions := p.Actions()
	parts := make([]string, len(actions))
	for i, a := range actions {
		parts[i] = fmt.Sprintf("%s=%q", falcon.Deref(a.Name), falcon.Deref(a.Value))
	}
	return strings.Join(parts, ", ")
}

func countResult(results []updateResult, outcome string) int {
	n := 0
	for _, r := range results {
		if r.Result == outcome {
			n++
		}
	}
	return n
}

// dedupe returns ids without repeats, in first-seen order, so a repeated ID
// is looked up, counted and changed once.
func dedupe(ids []string) []string {
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func alertNoun(n int) string {
	if n == 1 {
		return "alert"
	}
	return "alerts"
}

func idNoun(n int) string {
	if n == 1 {
		return "ID"
	}
	return "IDs"
}
