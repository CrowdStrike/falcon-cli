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

	"github.com/crowdstrike/gofalcon/falcon/models"
)

func TestTargetCID(t *testing.T) {
	t.Parallel()

	user := &models.DomainUser{Cid: "homecid"}
	tests := []struct {
		name       string
		configured string
		want       string
	}{
		{name: "falls back to user home cid", configured: "", want: "homecid"},
		{name: "uses configured cid", configured: "abcdef0123", want: "abcdef0123"},
		{name: "strips checksum and lowercases", configured: "ABCDEF0123-4F", want: "abcdef0123"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := targetCID(tt.configured, user); got != tt.want {
				t.Errorf("targetCID(%q) = %q, want %q", tt.configured, got, tt.want)
			}
		})
	}
}

func TestRoles(t *testing.T) {
	t.Parallel()

	t.Run("list shows every role", func(t *testing.T) {
		t.Parallel()
		env, _ := newUsersEnv(t)

		out, _, err := env.Run(NewUsersCmd(env.Factory), "roles", "list")
		if err != nil {
			t.Fatalf("roles list error = %v", err)
		}
		for _, s := range []string{"detections_analyst", "Falcon Console Guest"} {
			if !strings.Contains(out, s) {
				t.Errorf("stdout missing %q:\n%s", s, out)
			}
		}
	})

	tests := []struct {
		name    string
		args    []string
		wantOut string
		want    roleAction
	}{
		{
			name:    "grant to a user given by email",
			args:    []string{"roles", "grant", "--yes", "alice@example.com", "detections_analyst"},
			wantOut: "Granted 1 role(s) to alice@example.com",
			want:    roleAction{Action: "grant", CID: homeCID, UUID: aliceUUID, RoleIDs: []string{"detections_analyst"}},
		},
		{
			name:    "revoke from a user given by UUID",
			args:    []string{"roles", "revoke", "--yes", bobUUID, "detections_analyst", "falcon_console_guest"},
			wantOut: "Revoked 2 role(s) from bob@example.com",
			want:    roleAction{Action: "revoke", CID: homeCID, UUID: bobUUID, RoleIDs: []string{"detections_analyst", "falcon_console_guest"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newUsersEnv(t)

			out, _, err := env.Run(NewUsersCmd(env.Factory), tt.args...)
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if !strings.Contains(out, tt.wantOut) {
				t.Errorf("stdout = %q, want it to contain %q", out, tt.wantOut)
			}
			if actions := roleActions(t, rec); len(actions) != 1 || !equalAction(actions[0], tt.want) {
				t.Errorf("role actions = %+v, want [%+v]", actions, tt.want)
			}
		})
	}
}

func TestRoles_Confirmation(t *testing.T) {
	t.Parallel()

	t.Run("a script without --yes is refused before any request", func(t *testing.T) {
		t.Parallel()
		env, rec := newUsersEnv(t)
		_, _, err := env.Run(NewUsersCmd(env.Factory), "roles", "grant", "alice@example.com", "detections_analyst")
		if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
			t.Fatalf("error = %v, want a refusal that names --yes", err)
		}
		if got := rec.Requests(""); len(got) != 0 {
			t.Errorf("requests = %d, want none", len(got))
		}
	})

	t.Run("dry run looks the user up and changes nothing", func(t *testing.T) {
		t.Parallel()
		env, rec := newUsersEnv(t)
		out, _, err := env.Run(NewUsersCmd(env.Factory), "roles", "revoke", bobUUID, "detections_analyst", "--dry-run")
		if err != nil {
			t.Fatalf("roles revoke --dry-run error = %v", err)
		}
		if !strings.Contains(out, "Would revoke 1 role(s) from bob@example.com") {
			t.Errorf("stdout = %q, want the plan with the looked-up user", out)
		}
		if actions := roleActions(t, rec); len(actions) != 0 {
			t.Errorf("role actions = %+v, want none", actions)
		}
	})
}
