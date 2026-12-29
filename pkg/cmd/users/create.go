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
	"fmt"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type createOptions struct {
	Factory *factory.Factory

	Email     string
	FirstName string
	LastName  string
	Roles     []string
	Write     cmdutil.WriteOptions
	Output    string
}

// NewCmdCreate represents the users create command.
func NewCmdCreate(f *factory.Factory) *cobra.Command {
	opts := &createOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a user",
		Annotations: cmdutil.Annotations(falcon.ScopeUserManagementWrite),
		Long: templates.LongDesc(`
			Create a Falcon console user and optionally grant roles.

			The email address becomes the user's Falcon login. If single sign-on is not
			enabled, Falcon emails the user an activation link to set their own password.`),
		Example: templates.Examples(`
			# Create a user
			falcon users create --email jdoe@example.com --first-name Jane --last-name Doe

			# Create a user and grant roles
			falcon users create --email jdoe@example.com --first-name Jane --last-name Doe \
			  --role detections_analyst --role falcon_console_guest
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCreate(cmd, opts)
		},
	}

	cmd.Flags().StringVar(&opts.Email, "email", "", "Email address, used as the user's Falcon login")
	cmd.Flags().StringVar(&opts.FirstName, "first-name", "", "First name")
	cmd.Flags().StringVar(&opts.LastName, "last-name", "", "Last name")
	cmd.Flags().StringSliceVar(&opts.Roles, "role", nil, "Role ID to grant (repeat flag or comma-separated)")
	cmdutil.AddWriteFlags(cmd, &opts.Write)
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	_ = cmd.MarkFlagRequired("email")
	_ = cmd.MarkFlagRequired("first-name")
	_ = cmd.MarkFlagRequired("last-name")
	return cmd
}

func runCreate(cmd *cobra.Command, opts *createOptions) error {
	ctx := cmd.Context()
	if !users.IsEmail(opts.Email) {
		return cmdutil.FlagErrorf("--email %q is not an email address", opts.Email)
	}
	proceed, err := opts.Write.Begin(opts.Factory.IOStreams, cmdutil.Plan{
		Action: "create user " + opts.Email,
		Fields: cmdutil.FlagFields(cmd, false),
	})
	if err != nil || !proceed {
		return err
	}

	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}
	cfg, err := opts.Factory.Config()
	if err != nil {
		return err
	}

	user, err := users.Create(ctx, client, users.CreateParams{
		Email:     opts.Email,
		FirstName: opts.FirstName,
		LastName:  opts.LastName,
	})
	if err != nil {
		return err
	}

	ios := opts.Factory.IOStreams
	if err := cmdutil.PrintCreated(ios.Out, opts.Output, user, user.UUID); err != nil {
		return err
	}
	if len(opts.Roles) == 0 {
		return nil
	}

	err = users.ChangeRoles(ctx, client, users.RoleChange{
		Action:  users.ActionGrant,
		CID:     targetCID(cfg.CID, user),
		UUID:    user.UUID,
		RoleIDs: opts.Roles,
	})
	if err != nil {
		return fmt.Errorf("user %s was created but granting roles failed; retry with "+
			"'falcon users roles grant %s %s': %w", user.UUID, user.UUID, strings.Join(opts.Roles, " "), err)
	}
	// Stdout holds only the new user, so the note on the roles goes to stderr.
	fmt.Fprintf(ios.ErrOut, "Granted %s: %s\n", cmdutil.Count(len(opts.Roles), "role", "roles"), strings.Join(opts.Roles, ", "))
	return nil
}
