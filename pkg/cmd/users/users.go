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

// Package users implements the falcon users command group for Falcon user
// and role management.
package users

import (
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewUsersCmd represents the users command group.
func NewUsersCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "users <command>",
		Short: "Manage Falcon users and their roles",
		Annotations: cmdutil.Annotations(
			falcon.ScopeUserManagementRead,
			falcon.ScopeUserManagementWrite,
		),
		Long: templates.LongDesc(`
			List, create, and delete Falcon console users, and grant or revoke their roles.

			Wherever a user is expected you can pass either the user's UUID or the
			user's email address (their Falcon login); emails are resolved to UUIDs.`),
		Example: templates.Examples(`
			# List users
			falcon users list

			# Create a user and grant a role
			falcon users create --email jdoe@example.com --first-name Jane --last-name Doe --role falcon_console_guest

			# Grant roles to a user by email
			falcon users roles grant jdoe@example.com detections_analyst

			# Delete a user without prompting
			falcon users delete jdoe@example.com --yes
		`),
	}

	cmd.AddCommand(
		NewCmdList(f),
		NewCmdGet(f),
		NewCmdCreate(f),
		NewCmdDelete(f),
		NewCmdRoles(f),
	)
	return cmd
}

var userTableDef = &output.TableDefinition{
	Headers: []string{"EMAIL", "FIRST_NAME", "LAST_NAME", "STATUS", "CREATED", "LAST_LOGIN", "UUID"},
	ID:      "UUID",
	RowFunc: func(item any) []string {
		u, ok := item.(*models.DomainUser)
		if !ok || u == nil {
			return []string{"", "", "", "", "", "", ""}
		}
		return []string{
			u.UID, u.FirstName, u.LastName, u.Status,
			cmdutil.FormatDate(&u.CreatedAt), cmdutil.FormatDate(&u.LastLoginAt), u.UUID,
		}
	},
}

// describeUser renders a user as "email (uuid)" for status and prompt messages.
func describeUser(u *models.DomainUser) string {
	if u.UID == "" {
		return u.UUID
	}
	return u.UID + " (" + u.UUID + ")"
}
