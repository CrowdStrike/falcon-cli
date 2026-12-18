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
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type updateOptions struct {
	status          string
	assign          string
	unassign        bool
	addTags         []string
	removeTags      []string
	removeTagPrefix string
	comment         string
	showInUI        bool
	dryRun          bool
}

// NewCmdUpdate represents the alerts update command.
func NewCmdUpdate(f *factory.Factory) *cobra.Command {
	opts := &updateOptions{}

	cmd := &cobra.Command{
		Use:   "update <composite-id>... | -",
		Short: "Change the status, assignee, tags or comments of alerts",
		Long: templates.LongDesc(`
			Change one or more alerts. Give the IDs as arguments, or give "-"
			to read them from stdin, one per line.

			All the changes you set are sent together in one request for each
			1,000 alerts. Use --dry-run to see what would be sent.

			If fewer alerts changed than IDs were given, for example because an
			ID matched no alert, the command fails after reporting the count.`),
		Example: templates.Examples(`
			# Close an alert with a comment
			falcon alerts update <composite-id> --status closed --comment "False positive: lab host"

			# Take ownership of every new critical identity alert from today
			falcon alerts list --product idp --status new --severity critical --since 24h --all -q \
			  | falcon alerts update - --status in_progress --assign analyst@example.com

			# Check a change before you make it
			falcon alerts update <composite-id> --add-tag triage --dry-run
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := readIDs(args, f.IOStreams.In)
			if err != nil {
				return err
			}
			p := opts.params(cmd)
			if err := p.Validate(); err != nil {
				return err
			}

			out := f.IOStreams.Out
			if opts.dryRun {
				fmt.Fprintf(out, "Would update %d alerts with:\n", len(ids))
				for _, a := range p.Actions() {
					fmt.Fprintf(out, "  %s=%q\n", falcon.Deref(a.Name), falcon.Deref(a.Value))
				}
				return nil
			}

			client, err := f.FalconClient()
			if err != nil {
				return err
			}
			n, err := alerts.Update(cmd.Context(), client, ids, p)
			if err != nil {
				if n > 0 {
					fmt.Fprintf(f.IOStreams.ErrOut, "Updated %d alerts before the error.\n", n)
				}
				return err
			}
			fmt.Fprintf(out, "Updated %d of %d alerts\n", n, len(ids))
			if n < int64(len(ids)) {
				return fmt.Errorf("%w: %d of %d IDs did not match an alert", cmdutil.ErrIncomplete, int64(len(ids))-n, len(ids))
			}
			return nil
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
	cmd.Flags().BoolVar(&opts.dryRun, "dry-run", false, "Print the changes and the number of alerts, and send nothing")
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
