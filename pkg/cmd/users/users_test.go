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
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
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
	return newUsersEnvFailing(t, "")
}

// newUsersEnvFailing is newUsersEnv, but a delete of failUUID gets HTTP 500.
func newUsersEnvFailing(t *testing.T, failUUID string) (*cmdtest.Env, *cmdtest.Recorder) {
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
			if failUUID != "" && r.URL.Query().Get("user_uuid") == failUUID {
				falcontest.WriteJSON(t, w, http.StatusInternalServerError, map[string]any{"errors": []any{map[string]any{"code": 500, "message": "boom"}}})
				return
			}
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

// TestValidationSkipsAPI covers argument checks that must fail before the
// command sends any request.
func TestValidationSkipsAPI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		stdin   string
		wantErr string
	}{
		{name: "get without a user", args: []string{"get"}, wantErr: "requires at least 1 arg"},
		{name: "create without names", args: []string{"create", "--email", "c@example.com"}, wantErr: "required flag(s)"},
		{name: "create with a bad email", args: []string{"create", "--email", "carol", "--first-name", "C", "--last-name", "C"}, wantErr: "not an email address"},
		{name: "delete without --yes in a script", args: []string{"delete", "alice@example.com"}, wantErr: ErrConfirmationRequired.Error()},
		{name: "delete from stdin without --yes", args: []string{"delete", "-"}, stdin: "alice@example.com\n", wantErr: ErrConfirmationRequired.Error()},
		{name: "get with dash and a user", args: []string{"get", "alice@example.com", "-"}, wantErr: `"-" reads user UUIDs or emails from stdin`},
		{name: "grant without a role", args: []string{"roles", "grant", "alice@example.com"}, wantErr: "requires at least 2 arg"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newUsersEnv(t)
			env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(tt.stdin))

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

func equalAction(a, b roleAction) bool {
	return a.Action == b.Action && a.CID == b.CID && a.UUID == b.UUID && slices.Equal(a.RoleIDs, b.RoleIDs)
}
