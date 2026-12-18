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
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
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

	Users []string
	Yes   bool
}

// NewCmdDelete represents the users delete command.
func NewCmdDelete(f *factory.Factory) *cobra.Command {
	opts := &deleteOptions{Factory: f}

	cmd := &cobra.Command{
		Use:   "delete <uuid|email>...",
		Short: "Permanently delete users",
		Long: templates.LongDesc(`
			Permanently delete one or more users by UUID or login email address.

			Every user is looked up first; nothing is deleted if any of them does not exist.
			The command asks for confirmation in an interactive terminal. In scripts, or when
			FALCON_DISABLE_PROMPT=true, pass --yes to confirm.`),
		Example: templates.Examples(`
			# Delete a user, confirming at the prompt
			falcon users delete jdoe@example.com

			# Delete several users non-interactively
			falcon users delete jdoe@example.com 0d3e5f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6 --yes
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Users = args
			return runDelete(cmd.Context(), opts)
		},
	}

	cmd.Flags().BoolVarP(&opts.Yes, "yes", "y", false, "Delete without asking for confirmation")
	return cmd
}

func runDelete(ctx context.Context, opts *deleteOptions) error {
	ios := opts.Factory.IOStreams
	if !opts.Yes && !ios.CanPrompt() {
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

	if !opts.Yes {
		ok, err := confirm(ios.In, ios.ErrOut, deletePrompt(targets))
		if err != nil {
			return err
		}
		if !ok {
			return errAborted
		}
	}

	// Each user is deleted individually; keep going after a failure so one bad
	// record does not leave the rest of the batch untouched.
	var errs []error
	deleted := 0
	for _, u := range targets {
		if err := users.Delete(ctx, client, u.UUID); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", describeUser(u), err))
			continue
		}
		deleted++
		fmt.Fprintf(ios.Out, "Deleted user %s\n", describeUser(u))
	}

	if len(errs) > 0 {
		return fmt.Errorf("deleted %d of %d user(s): %w", deleted, len(targets), errors.Join(errs...))
	}
	fmt.Fprintf(ios.Out, "Deleted %d user(s)\n", deleted)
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

// confirm writes prompt to w and reports whether the answer read from r is
// "y" or "yes" (case-insensitive). Anything else, including no input, is "no".
func confirm(r io.Reader, w io.Writer, prompt string) (bool, error) {
	if _, err := io.WriteString(w, prompt); err != nil {
		return false, fmt.Errorf("writing confirmation prompt: %w", err)
	}
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("reading confirmation: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}
