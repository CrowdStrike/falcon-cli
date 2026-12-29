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

package users

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// ErrConfirmationRequired is returned when a destructive command cannot
// prompt for confirmation and --yes was not given.
var ErrConfirmationRequired = errors.New("confirmation required: re-run with --yes to delete without prompting")

// errAborted is returned when the user declines the confirmation prompt.
var errAborted = cmdutil.CancelErrorf("aborted: no users were deleted")

type deleteOptions struct {
	Factory *factory.Factory

	Users  []string
	Write  cmdutil.WriteOptions
	Output string
	Table  cmdutil.TableFormattingOptions
}

// deleteResult is one row of the users delete table.
type deleteResult struct {
	Email  string `json:"uid"`
	UUID   string `json:"uuid"`
	Result string `json:"result"`
	Error  string `json:"error,omitempty"`
}

var deleteResultTable = &output.TableDefinition{
	Headers: []string{"EMAIL", "RESULT", "ERROR", "UUID"},
	ID:      "UUID",
	RowFunc: func(item any) []string {
		r, ok := item.(deleteResult)
		if !ok {
			return []string{"", "", "", ""}
		}
		return []string{r.Email, r.Result, r.Error, r.UUID}
	},
}

// NewCmdDelete represents the users delete command.
func NewCmdDelete(f *factory.Factory) *cobra.Command {
	opts := &deleteOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "delete <uuid|email>... | -",
		Short: "Permanently delete users",
		Annotations: cmdutil.Annotations(
			falcon.ScopeUserManagementRead,
			falcon.ScopeUserManagementWrite,
		),
		Long: templates.LongDesc(`
			Permanently delete one or more users by UUID or login email address.
			Give them as arguments, or give "-" to read them from stdin, one per
			line; users from stdin need --yes.

			Every user is looked up first; nothing is deleted if any of them does not exist.
			The command prints a row for each user: deleted, or failed with the
			error. When any failed, it exits 1.
			The command asks for confirmation in an interactive terminal. In scripts, or when
			FALCON_DISABLE_PROMPT=true, pass --yes to confirm. --dry-run looks the users
			up, prints them, and deletes nothing.`),
		Example: templates.Examples(`
			# Delete a user, confirming at the prompt
			falcon users delete jdoe@example.com

			# See which users would be deleted
			falcon users delete jdoe@example.com --dry-run

			# Delete several users non-interactively
			falcon users delete jdoe@example.com 0d3e5f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6 --yes
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			users, err := cmdutil.ReadIDs(args, f.IOStreams.In, "user UUIDs or emails")
			if err != nil {
				return err
			}
			opts.Users = users
			return runDelete(cmd.Context(), opts)
		},
	}

	cmdutil.AddWriteFlags(cmd, &opts.Write)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table, deleteResultTable)
	return cmd
}

func runDelete(ctx context.Context, opts *deleteOptions) error {
	ios := opts.Factory.IOStreams
	if err := opts.Write.CheckCanConfirm(ios, "delete users"); err != nil {
		return ErrConfirmationRequired
	}

	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	targets, err := users.Lookup(ctx, client, opts.Users)
	if err != nil {
		return err
	}

	if opts.Write.DryRun {
		fmt.Fprintf(ios.Out, "Would permanently delete %d user(s):\n", len(targets))
		for _, u := range targets {
			fmt.Fprintf(ios.Out, "  %s\n", describeUser(u))
		}
		return nil
	}

	if !opts.Write.Yes {
		ok, err := cmdutil.Confirm(ios.In, ios.ErrOut, deletePrompt(targets))
		if err != nil {
			return err
		}
		if !ok {
			return errAborted
		}
	}

	// Each user is deleted individually; keep going after a failure so one bad
	// record does not leave the rest of the batch untouched.
	results := make([]deleteResult, 0, len(targets))
	failed := 0
	for _, u := range targets {
		r := deleteResult{Email: u.UID, UUID: u.UUID, Result: cmdutil.ResultDeleted}
		if err := users.Delete(ctx, client, u.UUID); err != nil {
			r.Result, r.Error = cmdutil.ResultFailed, err.Error()
			failed++
		}
		results = append(results, r)
	}
	if err := output.NewPrinter(output.Format(opts.Output), deleteResultTable, opts.Table.ToOutputTableOptions()).Print(ios.Out, results); err != nil {
		return err
	}
	if failed > 0 {
		return fmt.Errorf("%d of %s not deleted (see the ERROR column)", failed, cmdutil.Count(len(results), "user", "users"))
	}
	return nil
}

// deletePrompt lists the users about to be deleted and asks for confirmation.
func deletePrompt(users []*models.DomainUser) string {
	var b strings.Builder
	fmt.Fprintf(&b, "The following %d user(s) will be permanently deleted:\n", len(users))
	for _, u := range users {
		fmt.Fprintf(&b, "  %s\n", describeUser(u))
	}
	b.WriteString("Continue? [y/N]: ")
	return b.String()
}
