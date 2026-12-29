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
	"strings"
	"testing"
)

func TestCreate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		roles      []string
		configCID  string
		wantErrOut string
		wantAction *roleAction
	}{
		{
			name: "without roles makes no role request",
		},
		{
			name:       "grants roles in the user's home CID",
			roles:      []string{"detections_analyst", "falcon_console_guest"},
			wantErrOut: "Granted 2 roles: detections_analyst, falcon_console_guest\n",
			wantAction: &roleAction{Action: "grant", CID: homeCID, UUID: carolUUID, RoleIDs: []string{"detections_analyst", "falcon_console_guest"}},
		},
		{
			name:       "grants roles in the configured CID",
			roles:      []string{"detections_analyst"},
			configCID:  "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF-AB",
			wantAction: &roleAction{Action: "grant", CID: "ffffffffffffffffffffffffffffffff", UUID: carolUUID, RoleIDs: []string{"detections_analyst"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newUsersEnv(t)
			env.Config.CID = tt.configCID

			args := []string{"create", "--yes", "--email", "carol@example.com", "--first-name", "Carol", "--last-name", "Creator"}
			for _, r := range tt.roles {
				args = append(args, "--role", r)
			}
			out, errOut, err := env.Run(NewUsersCmd(env.Factory), args...)
			if err != nil {
				t.Fatalf("create error = %v", err)
			}
			// Stdout is the new user's UUID alone, for id=$(falcon users create ...).
			if out != carolUUID+"\n" {
				t.Errorf("stdout = %q, want the UUID alone", out)
			}
			if tt.wantErrOut != "" && errOut != tt.wantErrOut {
				t.Errorf("stderr = %q, want %q", errOut, tt.wantErrOut)
			}

			actions := roleActions(t, rec)
			if tt.wantAction == nil {
				if len(actions) != 0 {
					t.Errorf("role actions = %v, want none", actions)
				}
				return
			}
			if len(actions) != 1 || !equalAction(actions[0], *tt.wantAction) {
				t.Errorf("role actions = %+v, want [%+v]", actions, *tt.wantAction)
			}
		})
	}
}

func TestCreate_Confirmation(t *testing.T) {
	t.Parallel()
	args := []string{"create", "--email", "carol@example.com", "--first-name", "Carol", "--last-name", "Creator", "--role", "detections_analyst"}

	t.Run("a script without --yes is refused before any request", func(t *testing.T) {
		t.Parallel()
		env, rec := newUsersEnv(t)
		_, _, err := env.Run(NewUsersCmd(env.Factory), args...)
		if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
			t.Fatalf("error = %v, want a refusal that names --yes", err)
		}
		if got := rec.Requests(""); len(got) != 0 {
			t.Errorf("requests = %d, want none", len(got))
		}
	})

	t.Run("dry run prints the user and sends nothing", func(t *testing.T) {
		t.Parallel()
		env, rec := newUsersEnv(t)
		out, _, err := env.Run(NewUsersCmd(env.Factory), append(args, "--dry-run")...)
		if err != nil {
			t.Fatalf("create --dry-run error = %v", err)
		}
		for _, want := range []string{"Would create user carol@example.com:", "email: carol@example.com", "role: detections_analyst"} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout missing %q:\n%s", want, out)
			}
		}
		if got := rec.Requests(""); len(got) != 0 {
			t.Errorf("requests = %d, want none", len(got))
		}
	})
}
