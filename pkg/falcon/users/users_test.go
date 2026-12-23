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
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	queryUsersPath    = "/user-management/queries/users/v1"
	retrieveUsersPath = "/user-management/entities/users/GET/v1"
	usersPath         = "/user-management/entities/users/v1"
	roleActionPath    = "/user-management/entities/user-role-actions/v1"
	queryRolesPath    = "/user-management/queries/roles/v1"
	rolesPath         = "/user-management/entities/roles/GET/v2"
)

type testUser struct{ UUID, UID string }

var (
	alice = testUser{UUID: "aaaaaaaa-0000-0000-0000-000000000001", UID: "alice@example.com"}
	bob   = testUser{UUID: "bbbbbbbb-0000-0000-0000-000000000002", UID: "bob@example.com"}
)

var forbidden = map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}}

// directory is a fake user management API. It answers uid:'...' FQL filters
// and UUID retrievals the way the real API does, and records what it was sent.
type directory struct {
	t     *testing.T
	users []testUser

	mu        sync.Mutex
	filters   []string
	retrieved [][]string
}

func (d *directory) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == queryUsersPath:
		filter := r.URL.Query().Get("filter")
		d.filters = append(d.filters, filter)
		ids := []string{}
		for _, u := range d.users {
			if strings.Contains(strings.ToLower(filter), "uid:"+fqlQuote(strings.ToLower(u.UID))) {
				ids = append(ids, u.UUID)
			}
		}
		falcontest.WriteJSON(d.t, w, http.StatusOK, map[string]any{"resources": ids})
	case r.Method == http.MethodPost && r.URL.Path == retrieveUsersPath:
		var body struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			d.t.Errorf("decode body: %v", err)
		}
		d.retrieved = append(d.retrieved, body.IDs)
		out := []map[string]any{}
		for _, u := range d.users {
			if slices.Contains(body.IDs, u.UUID) {
				out = append(out, map[string]any{"uuid": u.UUID, "uid": u.UID})
			}
		}
		falcontest.WriteJSON(d.t, w, http.StatusOK, map[string]any{"resources": out})
	default:
		http.NotFound(w, r)
	}
}

func uuidsOf(users []*models.DomainUser) []string {
	out := make([]string, len(users))
	for i, u := range users {
		out[i] = u.UUID
	}
	return out
}

func TestLookup(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		refs        []string
		want        []string
		wantMissing string
		wantQueries int
	}{
		{name: "uuid only skips the email query", refs: []string{alice.UUID}, want: []string{alice.UUID}, wantQueries: 0},
		{name: "email resolves to uuid", refs: []string{"bob@example.com"}, want: []string{bob.UUID}, wantQueries: 1},
		{name: "email match is case-insensitive", refs: []string{"Alice@Example.COM"}, want: []string{alice.UUID}, wantQueries: 1},
		{name: "uuid match is case-insensitive", refs: []string{strings.ToUpper(bob.UUID)}, want: []string{bob.UUID}},
		{name: "mixed refs keep input order", refs: []string{"bob@example.com", alice.UUID}, want: []string{bob.UUID, alice.UUID}, wantQueries: 1},
		{name: "same user by uuid and email is returned once", refs: []string{alice.UUID, "alice@example.com"}, want: []string{alice.UUID}, wantQueries: 1},
		{name: "unknown email is reported", refs: []string{"alice@example.com", "nobody@example.com"}, wantMissing: "nobody@example.com", wantQueries: 1},
		{name: "unknown uuid is reported", refs: []string{"cccccccc-0000-0000-0000-000000000003"}, wantMissing: "cccccccc-0000-0000-0000-000000000003"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := &directory{t: t, users: []testUser{alice, bob}}
			c := falcontest.NewClient(t, dir)

			got, err := Lookup(t.Context(), c, tt.refs)

			if len(dir.filters) != tt.wantQueries {
				t.Errorf("QueryUserV1 calls = %d, want %d", len(dir.filters), tt.wantQueries)
			}
			if tt.wantMissing != "" {
				if !errors.Is(err, ErrNotFound) {
					t.Fatalf("err = %v, want ErrNotFound", err)
				}
				if !strings.Contains(err.Error(), tt.wantMissing) {
					t.Errorf("err = %q, want it to name %q", err, tt.wantMissing)
				}
				return
			}
			if err != nil {
				t.Fatalf("Lookup() error = %v", err)
			}
			if !slices.Equal(uuidsOf(got), tt.want) {
				t.Errorf("Lookup() = %v, want %v", uuidsOf(got), tt.want)
			}
		})
	}
}

func TestLookup_BatchesEmailQueries(t *testing.T) {
	t.Parallel()

	var all []testUser
	var refs []string
	for i := range emailsPerQuery + 1 {
		u := testUser{UUID: fmt.Sprintf("uuid-%03d", i), UID: fmt.Sprintf("user%03d@example.com", i)}
		all = append(all, u)
		refs = append(refs, u.UID)
	}
	dir := &directory{t: t, users: all}
	c := falcontest.NewClient(t, dir)

	got, err := Lookup(t.Context(), c, refs)
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if len(got) != len(refs) {
		t.Errorf("got %d users, want %d", len(got), len(refs))
	}
	if len(dir.filters) != 2 {
		t.Errorf("QueryUserV1 calls = %d, want 2", len(dir.filters))
	}
	if len(dir.retrieved) != 1 {
		t.Errorf("RetrieveUsersGETV1 calls = %d, want 1", len(dir.retrieved))
	}
}

func TestLookup_QueryError(t *testing.T) {
	t.Parallel()
	var retrieved bool
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == retrieveUsersPath {
			retrieved = true
		}
		falcontest.WriteJSON(t, w, http.StatusForbidden, forbidden)
	}))

	_, err := Lookup(t.Context(), c, []string{"alice@example.com"})
	if err == nil || !strings.Contains(err.Error(), "User Management: Read") {
		t.Errorf("Lookup() error = %v, want the User Management: Read scope hint", err)
	}
	if retrieved {
		t.Error("RetrieveUsersGETV1 called after the query failed")
	}
}

func TestList(t *testing.T) {
	t.Parallel()
	var gotQuery string
	dir := &directory{t: t, users: []testUser{alice, bob}}
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == queryUsersPath {
			gotQuery = r.URL.RawQuery
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{alice.UUID, bob.UUID}})
			return
		}
		dir.ServeHTTP(w, r)
	}))

	got, _, err := List(t.Context(), c, ListParams{Filter: "last_name:'Doe'", Sort: "uid|desc", Limit: 10}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if !slices.Equal(uuidsOf(got), []string{alice.UUID, bob.UUID}) {
		t.Errorf("List() = %v, want alice, bob", uuidsOf(got))
	}
	for _, want := range []string{"limit=10", "offset=0", "sort=uid%7Cdesc", "filter=last_name"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
}

func TestList_EmptySkipsRetrieve(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != queryUsersPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{}})
	}))

	got, _, err := List(t.Context(), c, ListParams{Limit: 10}, nil)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("List() = %#v, want an empty non-nil slice", got)
	}
}

func TestCreate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		status  int
		resp    map[string]any
		wantErr string
	}{
		{
			name:   "returns the created user",
			status: http.StatusCreated,
			resp:   map[string]any{"resources": []map[string]any{{"uuid": alice.UUID, "uid": alice.UID}}},
		},
		{
			name:    "reports errors from a response without a user",
			status:  http.StatusCreated,
			resp:    map[string]any{"resources": []any{}, "errors": []map[string]any{{"code": 400, "message": "user exists"}}},
			wantErr: "CreateUserV1: user exists",
		},
		{
			name:    "reports a response without a user or errors",
			status:  http.StatusCreated,
			resp:    map[string]any{"resources": []any{}},
			wantErr: "the API returned no user record",
		},
		{
			name:    "maps a 403 to the write scope",
			status:  http.StatusForbidden,
			resp:    forbidden,
			wantErr: "User Management: Write",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var body map[string]any
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != usersPath {
					http.NotFound(w, r)
					return
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode body: %v", err)
				}
				falcontest.WriteJSON(t, w, tt.status, tt.resp)
			}))

			got, err := Create(t.Context(), c, CreateParams{Email: alice.UID, FirstName: "Alice", LastName: "Doe"})
			if body["uid"] != alice.UID || body["first_name"] != "Alice" || body["last_name"] != "Doe" {
				t.Errorf("request body = %v, want uid, first_name and last_name", body)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("Create() error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}
			if got.UUID != alice.UUID {
				t.Errorf("Create() UUID = %q, want %q", got.UUID, alice.UUID)
			}
		})
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	var gotQuery string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != usersPath {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []any{}})
	}))

	if err := Delete(t.Context(), c, alice.UUID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if gotQuery != "user_uuid="+alice.UUID {
		t.Errorf("query = %q, want user_uuid=%s", gotQuery, alice.UUID)
	}
}

func TestListRoles(t *testing.T) {
	t.Parallel()
	var gotIDs []string
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == queryRolesPath:
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"r1", "r2"}})
		case r.Method == http.MethodPost && r.URL.Path == rolesPath:
			var body struct {
				IDs []string `json:"ids"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode body: %v", err)
			}
			gotIDs = body.IDs
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []map[string]any{{"id": "r1"}, {"id": "r2"}}})
		default:
			http.NotFound(w, r)
		}
	}))

	got, err := ListRoles(t.Context(), c)
	if err != nil {
		t.Fatalf("ListRoles() error = %v", err)
	}
	if len(got) != 2 || *got[0].ID != "r1" || *got[1].ID != "r2" {
		t.Errorf("ListRoles() = %v, want r1, r2", got)
	}
	if !slices.Equal(gotIDs, []string{"r1", "r2"}) {
		t.Errorf("entities ids = %v, want [r1 r2]", gotIDs)
	}
}

func TestListRoles_EmptySkipsEntities(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != queryRolesPath {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{}})
	}))

	got, err := ListRoles(t.Context(), c)
	if err != nil {
		t.Fatalf("ListRoles() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("ListRoles() = %#v, want an empty non-nil slice", got)
	}
}

func TestChangeRoles(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		status  int
		resp    map[string]any
		wantErr string
	}{
		{name: "succeeds", status: http.StatusOK, resp: map[string]any{"resources": []any{}}},
		{
			name:    "reports errors in a successful response",
			status:  http.StatusOK,
			resp:    map[string]any{"errors": []map[string]any{{"code": 400, "message": "role not found"}}},
			wantErr: "UserRolesActionV1: role not found",
		},
		{name: "maps a 403 to the write scope", status: http.StatusForbidden, resp: forbidden, wantErr: "User Management: Write"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var body map[string]any
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != roleActionPath {
					http.NotFound(w, r)
					return
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode body: %v", err)
				}
				falcontest.WriteJSON(t, w, tt.status, tt.resp)
			}))

			err := ChangeRoles(t.Context(), c, RoleChange{Action: ActionRevoke, CID: "cid1", UUID: bob.UUID, RoleIDs: []string{"a", "b"}})
			if body["action"] != ActionRevoke || body["cid"] != "cid1" || body["uuid"] != bob.UUID {
				t.Errorf("request body = %v, want action, cid and uuid", body)
			}
			if roles, _ := body["role_ids"].([]any); len(roles) != 2 {
				t.Errorf("role_ids = %v, want [a b]", body["role_ids"])
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("ChangeRoles() error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Errorf("ChangeRoles() error = %v", err)
			}
		})
	}
}

func TestEmailFilter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		emails []string
		want   string
	}{
		{name: "single", emails: []string{"a@x.com"}, want: "uid:'a@x.com'"},
		{name: "or-joined", emails: []string{"a@x.com", "b@x.com"}, want: "uid:'a@x.com',uid:'b@x.com'"},
		{name: "quote is escaped", emails: []string{"o'neil@x.com"}, want: `uid:'o\'neil@x.com'`},
		{name: "backslash is escaped", emails: []string{`a\b@x.com`}, want: `uid:'a\\b@x.com'`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := emailFilter(tt.emails); got != tt.want {
				t.Errorf("emailFilter(%v) = %q, want %q", tt.emails, got, tt.want)
			}
		})
	}
}

func TestPayloadErrors(t *testing.T) {
	t.Parallel()

	msg := "role not found"
	if err := payloadErrors(nil); err != nil {
		t.Errorf("payloadErrors(nil) = %v, want nil", err)
	}
	if err := payloadErrors([]*models.MsaAPIError{nil, {}}); err != nil {
		t.Errorf("payloadErrors without messages = %v, want nil", err)
	}
	err := payloadErrors([]*models.MsaAPIError{{Message: &msg}})
	if err == nil || err.Error() != msg {
		t.Errorf("payloadErrors = %v, want %q", err, msg)
	}
}
