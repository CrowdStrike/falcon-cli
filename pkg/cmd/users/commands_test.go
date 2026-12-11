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
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
)

const (
	queryUsersPath    = "/user-management/queries/users/v1"
	retrieveUsersPath = "/user-management/entities/users/GET/v1"
	usersPath         = "/user-management/entities/users/v1"
	roleActionPath    = "/user-management/entities/user-role-actions/v1"
	queryRolesPath    = "/user-management/queries/roles/v1"
	rolesPath         = "/user-management/entities/roles/GET/v2"

	homeCID   = "0123456789abcdef0123456789abcdef"
	aliceUUID = "aaaaaaaa-1111-4000-8000-000000000001"
	bobUUID   = "bbbbbbbb-2222-4000-8000-000000000002"
	carolUUID = "cccccccc-3333-4000-8000-000000000003"
	nobody    = "nobody@example.com"
)

// fakeUser is a user record as the fake API returns it.
type fakeUser struct {
	UUID      string `json:"uuid"`
	UID       string `json:"uid"`
	CID       string `json:"cid"`
	Status    string `json:"status"`
	LastLogin string `json:"last_login_at,omitempty"`
}

var directoryUsers = []fakeUser{
	{UUID: aliceUUID, UID: "alice@example.com", CID: homeCID, Status: "active", LastLogin: "2026-11-30T08:30:00Z"},
	{UUID: bobUUID, UID: "bob@example.com", CID: homeCID, Status: "pending"},
}

// newUsersEnv serves a fake user management API with alice and bob. Email
// queries match on the uid:'...' clauses in the filter, the way the real API
// does, so unknown emails resolve to nothing.
func newUsersEnv(t *testing.T) (*cmdtest.Env, *cmdtest.Recorder) {
	t.Helper()
	ok := func(w http.ResponseWriter, body any) { falcontest.WriteJSON(t, w, http.StatusOK, body) }
	rec := cmdtest.NewRecorder(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case http.MethodGet + " " + queryUsersPath:
			filter := r.URL.Query().Get("filter")
			ids := []string{}
			for _, u := range directoryUsers {
				if filter == "" || strings.Contains(filter, "'"+u.UID+"'") {
					ids = append(ids, u.UUID)
				}
			}
			ok(w, map[string]any{"resources": ids})
		case http.MethodPost + " " + retrieveUsersPath:
			var body struct {
				IDs []string `json:"ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			found := []fakeUser{}
			for _, u := range directoryUsers {
				if slices.Contains(body.IDs, u.UUID) {
					found = append(found, u)
				}
			}
			ok(w, map[string]any{"resources": found})
		case http.MethodPost + " " + usersPath:
			falcontest.WriteJSON(t, w, http.StatusCreated, map[string]any{"resources": []any{
				map[string]any{"uuid": carolUUID, "uid": "carol@example.com", "cid": homeCID},
			}})
		case http.MethodDelete + " " + usersPath, http.MethodPost + " " + roleActionPath:
			ok(w, map[string]any{"errors": []any{}})
		case http.MethodGet + " " + queryRolesPath:
			ok(w, map[string]any{"resources": []string{"detections_analyst", "falcon_console_guest"}})
		case http.MethodPost + " " + rolesPath:
			ok(w, map[string]any{"resources": []any{
				map[string]any{"id": "detections_analyst", "display_name": "Detections Analyst"},
				map[string]any{"id": "falcon_console_guest", "display_name": "Falcon Console Guest"},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	return cmdtest.NewEnv(t, rec), rec
}

// roleAction is the decoded body of a user-role-actions request.
type roleAction struct {
	Action  string   `json:"action"`
	CID     string   `json:"cid"`
	UUID    string   `json:"uuid"`
	RoleIDs []string `json:"role_ids"`
}

func roleActions(t *testing.T, rec *cmdtest.Recorder) []roleAction {
	t.Helper()
	var out []roleAction
	for _, r := range rec.Requests(roleActionPath) {
		var a roleAction
		if err := json.Unmarshal([]byte(r.Body), &a); err != nil {
			t.Fatalf("decode role action: %v", err)
		}
		out = append(out, a)
	}
	return out
}

func TestList(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		want    string
		wantSub []string
		notSub  []string
	}{
		{
			name: "csv with chosen columns",
			args: []string{"--output", "csv", "--columns", "email,status,last_login"},
			want: "EMAIL,STATUS,LAST_LOGIN\nalice@example.com,active,2026-11-30\nbob@example.com,pending,\n",
		},
		{
			name:    "client-side grep",
			args:    []string{"--grep", "pending"},
			wantSub: []string{"bob@example.com"},
			notSub:  []string{"alice@example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, _ := newUsersEnv(t)

			out, _, err := env.Run(NewUsersCmd(env.Factory), append([]string{"list"}, tt.args...)...)
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			if tt.want != "" && out != tt.want {
				t.Errorf("stdout =\n%s\nwant\n%s", out, tt.want)
			}
			for _, s := range tt.wantSub {
				if !strings.Contains(out, s) {
					t.Errorf("stdout missing %q:\n%s", s, out)
				}
			}
			for _, s := range tt.notSub {
				if strings.Contains(out, s) {
					t.Errorf("stdout contains %q:\n%s", s, out)
				}
			}
		})
	}
}

// TestValidationSkipsAPI covers argument checks that must fail before the
// command sends any request.
func TestValidationSkipsAPI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "list limit above maximum", args: []string{"list", "--limit", "501"}, wantErr: "between 1 and 500"},
		{name: "list limit zero", args: []string{"list", "--limit", "0"}, wantErr: "between 1 and 500"},
		{name: "get without a user", args: []string{"get"}, wantErr: "requires at least 1 arg"},
		{name: "create without names", args: []string{"create", "--email", "c@example.com"}, wantErr: "required flag(s)"},
		{name: "create with a bad email", args: []string{"create", "--email", "carol", "--first-name", "C", "--last-name", "C"}, wantErr: "not an email address"},
		{name: "delete without --yes in a script", args: []string{"delete", "alice@example.com"}, wantErr: ErrConfirmationRequired.Error()},
		{name: "grant without a role", args: []string{"roles", "grant", "alice@example.com"}, wantErr: "requires at least 2 arg"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newUsersEnv(t)

			_, _, err := env.Run(NewUsersCmd(env.Factory), tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

func TestGet(t *testing.T) {
	t.Parallel()
	env, _ := newUsersEnv(t)

	out, _, err := env.Run(NewUsersCmd(env.Factory), "get", "bob@example.com")
	if err != nil {
		t.Fatalf("get error = %v", err)
	}
	if !strings.Contains(out, bobUUID) || strings.Contains(out, "alice@example.com") {
		t.Errorf("stdout should show only bob:\n%s", out)
	}

	_, _, err = env.Run(NewUsersCmd(env.Factory), "get", nobody)
	if !errors.Is(err, users.ErrNotFound) {
		t.Errorf("get %s error = %v, want ErrNotFound", nobody, err)
	}
}

func TestCreate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		roles      []string
		configCID  string
		wantOut    []string
		wantAction *roleAction
	}{
		{
			name:    "without roles makes no role request",
			wantOut: []string{"Created user carol@example.com (" + carolUUID + ")"},
		},
		{
			name:       "grants roles in the user's home CID",
			roles:      []string{"detections_analyst", "falcon_console_guest"},
			wantOut:    []string{"Granted 2 role(s)"},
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

			args := []string{"create", "--email", "carol@example.com", "--first-name", "Carol", "--last-name", "Creator"}
			for _, r := range tt.roles {
				args = append(args, "--role", r)
			}
			out, _, err := env.Run(NewUsersCmd(env.Factory), args...)
			if err != nil {
				t.Fatalf("create error = %v", err)
			}
			for _, s := range tt.wantOut {
				if !strings.Contains(out, s) {
					t.Errorf("stdout missing %q:\n%s", s, out)
				}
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

func TestDelete(t *testing.T) {
	t.Parallel()

	t.Run("deletes every user given by email or UUID", func(t *testing.T) {
		t.Parallel()
		env, rec := newUsersEnv(t)

		out, _, err := env.Run(NewUsersCmd(env.Factory), "delete", "alice@example.com", bobUUID, "--yes")
		if err != nil {
			t.Fatalf("delete error = %v", err)
		}
		if !strings.Contains(out, "Deleted 2 user(s)") {
			t.Errorf("stdout = %q", out)
		}
		var deleted []string
		for _, r := range rec.Requests(usersPath) {
			if r.Method == http.MethodDelete {
				deleted = append(deleted, r.Query.Get("user_uuid"))
			}
		}
		if want := []string{aliceUUID, bobUUID}; !slices.Equal(deleted, want) {
			t.Errorf("deleted = %q, want %q", deleted, want)
		}
	})

	t.Run("deletes nothing when any user is unknown", func(t *testing.T) {
		t.Parallel()
		env, rec := newUsersEnv(t)

		_, _, err := env.Run(NewUsersCmd(env.Factory), "delete", "alice@example.com", nobody, "-y")
		if !errors.Is(err, users.ErrNotFound) {
			t.Fatalf("delete error = %v, want ErrNotFound", err)
		}
		for _, r := range rec.Requests(usersPath) {
			if r.Method == http.MethodDelete {
				t.Errorf("sent DELETE for %s although a user was unknown", r.Query.Get("user_uuid"))
			}
		}
	})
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
			args:    []string{"roles", "grant", "alice@example.com", "detections_analyst"},
			wantOut: "Granted 1 role(s) to alice@example.com",
			want:    roleAction{Action: "grant", CID: homeCID, UUID: aliceUUID, RoleIDs: []string{"detections_analyst"}},
		},
		{
			name:    "revoke from a user given by UUID",
			args:    []string{"roles", "revoke", bobUUID, "detections_analyst", "falcon_console_guest"},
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

func equalAction(a, b roleAction) bool {
	return a.Action == b.Action && a.CID == b.CID && a.UUID == b.UUID && slices.Equal(a.RoleIDs, b.RoleIDs)
}
