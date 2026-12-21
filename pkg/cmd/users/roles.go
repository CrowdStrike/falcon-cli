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

// NewCmdRoles represents the users roles command group.
func NewCmdRoles(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "roles <command>",
		Short: "List roles and grant or revoke them",
		Annotations: map[string]string{
			cmdutil.AnnotationScopes: "User Management: Read\n" +
				"User Management: Write",
		},
		Long: templates.LongDesc(`List the roles available in the customer account, and grant or revoke roles for a user.`),
		Example: templates.Examples(`
			# List available roles
			falcon users roles list

			# Grant two roles to a user
			falcon users roles grant jdoe@example.com detections_analyst falcon_console_guest

			# Revoke a role
			falcon users roles revoke jdoe@example.com detections_analyst
		`),
	}

	cmd.AddCommand(
		NewCmdRolesList(f),
		newCmdRoleAction(f, users.ActionGrant),
		newCmdRoleAction(f, users.ActionRevoke),
	)
	return cmd
}

var roleTableDef = &output.TableDefinition{
	Headers: []string{"ID", "NAME", "DESCRIPTION"},
	RowFunc: func(item any) []string {
		r, ok := item.(*models.DomainRole)
		if !ok || r == nil {
			return []string{"", "", ""}
		}
		return []string{falcon.Deref(r.ID), falcon.Deref(r.DisplayName), falcon.Deref(r.Description)}
	},
}

type rolesListOptions struct {
	Factory *factory.Factory

	Output string
	Table  cmdutil.TableFormattingOptions
	Client cmdutil.ClientFilterOptions
}

// NewCmdRolesList represents the users roles list command.
func NewCmdRolesList(f *factory.Factory) *cobra.Command {
	opts := &rolesListOptions{Factory: f}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List available roles",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "User Management: Read"},
		Long:        templates.LongDesc(`List the roles that can be granted to users in the customer account.`),
		Example: templates.Examples(`
			# List available roles
			falcon users roles list

			# Find roles whose name or description mentions "detection"
			falcon users roles list --grep detection
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRolesList(cmd.Context(), opts)
		},
	}

	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)
	return cmd
}

func runRolesList(ctx context.Context, opts *rolesListOptions) error {
	client, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}

	roles, err := users.ListRoles(ctx, client)
	if err != nil {
		return err
	}

	roles = output.FilterAndSort(roles, roleTableDef, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), roleTableDef, opts.Table.ToOutputTableOptions())
	return printer.Print(opts.Factory.IOStreams.Out, roles)
}

// newCmdRoleAction builds the users roles grant and users roles revoke commands.
func newCmdRoleAction(f *factory.Factory, action string) *cobra.Command {
	verb, prep := "Grant", "to"
	if action == users.ActionRevoke {
		verb, prep = "Revoke", "from"
	}

	var write cmdutil.WriteOptions
	cmd := &cobra.Command{
		Use:   action + " <uuid|email> <role-id>...",
		Short: fmt.Sprintf("%s roles %s a user", verb, prep),
		Annotations: map[string]string{
			cmdutil.AnnotationScopes: "User Management: Read\n" +
				"User Management: Write",
		},
		Long: templates.LongDesc(fmt.Sprintf(`
			%s one or more roles %s a user. The user may be given by UUID or login email.
			Role IDs are listed by 'falcon users roles list'.`, verb, prep)),
		Example: templates.Examples(fmt.Sprintf(`
			# %s a role %s a user
			falcon users roles %s jdoe@example.com detections_analyst
		`, verb, prep, action)),
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := write.CheckCanConfirm(f.IOStreams, action+" roles"); err != nil {
				return err
			}
			client, err := f.FalconClient()
			if err != nil {
				return err
			}
			cfg, err := f.Config()
			if err != nil {
				return err
			}

			found, err := users.Lookup(cmd.Context(), client, args[:1])
			if err != nil {
				return err
			}
			user := found[0]

			req := users.RoleChange{
				Action:  action,
				CID:     targetCID(cfg.CID, user),
				UUID:    user.UUID,
				RoleIDs: args[1:],
			}
			proceed, err := write.Begin(f.IOStreams, cmdutil.Plan{
				Action: fmt.Sprintf("%s %d role(s) %s %s", strings.ToLower(verb), len(req.RoleIDs), prep, describeUser(user)),
				Fields: []cmdutil.PlanField{{Name: "roles", Value: strings.Join(req.RoleIDs, ", ")}, {Name: "cid", Value: req.CID}},
			})
			if err != nil || !proceed {
				return err
			}
			if err := users.ChangeRoles(cmd.Context(), client, req); err != nil {
				return err
			}

			past := map[string]string{users.ActionGrant: "Granted", users.ActionRevoke: "Revoked"}[action]
			fmt.Fprintf(f.IOStreams.Out, "%s %d role(s) %s %s: %s\n",
				past, len(req.RoleIDs), prep, describeUser(user), strings.Join(req.RoleIDs, ", "))
			return nil
		},
	}
	cmdutil.AddWriteFlags(cmd, &write)
	return cmd
}

// targetCID returns the CID that role grants apply to: the configured CID
// (--cid / FALCON_CID) when set, otherwise the user's home CID.
func targetCID(configured string, user *models.DomainUser) string {
	if configured == "" {
		return user.Cid
	}
	// A checksummed CID ("<cid>-XX") is accepted in config; the API wants the bare, lowercase CID.
	cid, _, _ := strings.Cut(configured, "-")
	return strings.ToLower(cid)
}
