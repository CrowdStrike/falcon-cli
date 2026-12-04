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

package e2e_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/users"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
)

// recordedRequest is one request seen by a recordingServer.
type recordedRequest struct {
	method string
	path   string
	query  string
	body   string
}

// recordingServer replays fixtures like newMockServer and also records every
// request, so specs can assert on what was (or was not) sent.
type recordingServer struct {
	*httptest.Server

	mu       sync.Mutex
	requests []recordedRequest
}

func newRecordingServer(routes []route) *recordingServer {
	rs := &recordingServer{}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rs.mu.Lock()
		rs.requests = append(rs.requests, recordedRequest{
			method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: string(body),
		})
		rs.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		for _, rt := range routes {
			if r.Method == rt.method && strings.HasPrefix(r.URL.Path, rt.prefix) {
				status := rt.status
				if status == 0 {
					status = http.StatusOK
				}
				w.WriteHeader(status)
				_, _ = w.Write(mustReadFixture(rt.fixture))
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"code":404,"message":"not found"}]}`))
	}))
	return rs
}

// requestsTo returns the recorded requests matching method and path prefix.
func (rs *recordingServer) requestsTo(method, prefix string) []recordedRequest {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	var out []recordedRequest
	for _, r := range rs.requests {
		if r.method == method && strings.HasPrefix(r.path, prefix) {
			out = append(out, r)
		}
	}
	return out
}

// runUsers executes a users subcommand in-process and returns stdout+stderr.
func runUsers(f *factory.Factory, stdout *bytes.Buffer, args ...string) (string, error) {
	stdout.Reset()
	cmd := users.NewUsersCmd(f)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err := cmd.Execute()
	return stdout.String(), err
}

const (
	usersQueryPath     = "/user-management/queries/users/v1"
	usersEntitiesPath  = "/user-management/entities/users/GET/v1"
	usersPath          = "/user-management/entities/users/v1"
	usersRoleAction    = "/user-management/entities/user-role-actions/v1"
	rolesQueryPath     = "/user-management/queries/roles/v1"
	rolesEntitiesPath  = "/user-management/entities/roles/GET/v2"
	aliceUUID          = "aaaaaaaa-1111-4000-8000-000000000001"
	bobUUID            = "bbbbbbbb-2222-4000-8000-000000000002"
	carolUUID          = "cccccccc-3333-4000-8000-000000000003"
	fixtureCID         = "0123456789abcdef0123456789abcdef"
	unknownUserAddress = "nobody@example.com"
)

var _ = Describe("falcon users", Label("users"), func() {
	var routes []route

	BeforeEach(func() {
		routes = []route{
			{method: http.MethodGet, prefix: usersQueryPath, fixture: "users_query.json"},
			{method: http.MethodPost, prefix: usersEntitiesPath, fixture: "users_entities.json"},
			{method: http.MethodPost, prefix: usersPath, fixture: "users_create.json", status: http.StatusCreated},
			{method: http.MethodDelete, prefix: usersPath, fixture: "users_delete.json"},
			{method: http.MethodPost, prefix: usersRoleAction, fixture: "users_role_action.json"},
			{method: http.MethodGet, prefix: rolesQueryPath, fixture: "users_roles_query.json"},
			{method: http.MethodPost, prefix: rolesEntitiesPath, fixture: "users_roles_entities.json"},
		}
	})

	Describe("list", func() {
		It("lists users in table format", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "list")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("EMAIL"))
			Expect(out).To(ContainSubstring("alice@example.com"))
			Expect(out).To(ContainSubstring("bob@example.com"))
			Expect(out).To(ContainSubstring("2026-01-15"))
		})

		It("passes filter, sort, limit and offset to the API", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "list",
				"--filter", "last_name:'Analyst'", "--sort", "uid|desc", "--limit", "10", "--offset", "5")
			Expect(err).NotTo(HaveOccurred(), out)

			reqs := server.requestsTo(http.MethodGet, usersQueryPath)
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].query).To(ContainSubstring("limit=10"))
			Expect(reqs[0].query).To(ContainSubstring("offset=5"))
			Expect(reqs[0].query).To(ContainSubstring("sort=uid%7Cdesc"))
			Expect(reqs[0].query).To(ContainSubstring("filter=last_name"))
		})

		It("outputs JSON", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring(`"uid": "alice@example.com"`))
		})

		It("outputs CSV", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "list", "--output", "csv", "--columns", "email,status,last_login")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal(
				"EMAIL,STATUS,LAST_LOGIN\n" +
					"alice@example.com,active,2026-11-30\n" +
					"bob@example.com,pending,\n"))
		})

		It("greps client-side", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "list", "--grep", "pending")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("bob@example.com"))
			Expect(out).NotTo(ContainSubstring("alice@example.com"))
		})

		It("rejects a limit above the API maximum", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runUsers(f, stdout, "list", "--limit", "501")
			Expect(err).To(MatchError(ContainSubstring("between 1 and 500")))
			Expect(server.requestsTo(http.MethodGet, usersQueryPath)).To(BeEmpty())
		})

		It("rejects a bare field name as invalid FQL", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runUsers(f, stdout, "list", "--filter", "status")
			Expect(err).To(MatchError(ContainSubstring("invalid FQL filter")))
		})
	})

	Describe("get", func() {
		It("resolves an email to a UUID", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "get", "bob@example.com")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring(bobUUID))
			Expect(out).NotTo(ContainSubstring("alice@example.com"))

			reqs := server.requestsTo(http.MethodGet, usersQueryPath)
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].query).To(ContainSubstring("filter=uid%3A%27bob%40example.com%27"))
		})

		It("gets by UUID without an email query", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "get", aliceUUID, "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring(`"uid": "alice@example.com"`))
			Expect(server.requestsTo(http.MethodGet, usersQueryPath)).To(BeEmpty())
		})

		It("fails when a user does not exist", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runUsers(f, stdout, "get", unknownUserAddress)
			Expect(err).To(MatchError(ContainSubstring("user not found: " + unknownUserAddress)))
		})

		It("requires at least one user", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runUsers(f, stdout, "get")
			Expect(err).To(HaveOccurred())
		})
	})

	Describe("create", Label("write"), func() {
		It("creates a user", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "create",
				"--email", "carol@example.com", "--first-name", "Carol", "--last-name", "Creator")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Created user carol@example.com (" + carolUUID + ")"))

			reqs := server.requestsTo(http.MethodPost, usersPath)
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].body).To(ContainSubstring(`"uid":"carol@example.com"`))
			Expect(reqs[0].body).To(ContainSubstring(`"first_name":"Carol"`))
			Expect(server.requestsTo(http.MethodPost, usersRoleAction)).To(BeEmpty())
		})

		It("grants roles after creating the user", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "create",
				"--email", "carol@example.com", "--first-name", "Carol", "--last-name", "Creator",
				"--role", "detections_analyst", "--role", "falcon_console_guest")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Granted 2 role(s)"))

			reqs := server.requestsTo(http.MethodPost, usersRoleAction)
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].body).To(ContainSubstring(`"action":"grant"`))
			Expect(reqs[0].body).To(ContainSubstring(`"uuid":"` + carolUUID + `"`))
			Expect(reqs[0].body).To(ContainSubstring(`"cid":"` + fixtureCID + `"`))
			Expect(reqs[0].body).To(ContainSubstring(`"role_ids":["detections_analyst","falcon_console_guest"]`))
		})

		It("requires email, first and last name", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runUsers(f, stdout, "create", "--email", "carol@example.com")
			Expect(err).To(MatchError(ContainSubstring("required flag(s)")))
			Expect(server.requestsTo(http.MethodPost, usersPath)).To(BeEmpty())
		})

		It("rejects an email without @", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runUsers(f, stdout, "create", "--email", "carol", "--first-name", "C", "--last-name", "C")
			Expect(err).To(MatchError(ContainSubstring("not an email address")))
			Expect(server.requestsTo(http.MethodPost, usersPath)).To(BeEmpty())
		})
	})

	Describe("delete", Label("write"), func() {
		It("refuses to delete without --yes when it cannot prompt", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runUsers(f, stdout, "delete", "alice@example.com")
			Expect(err).To(MatchError(users.ErrConfirmationRequired))
			Expect(server.requestsTo(http.MethodDelete, usersPath)).To(BeEmpty())
		})

		It("deletes users by email and UUID with --yes", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "delete", "alice@example.com", bobUUID, "--yes")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Deleted 2 user(s)"))

			reqs := server.requestsTo(http.MethodDelete, usersPath)
			Expect(reqs).To(HaveLen(2))
			Expect(reqs[0].query).To(Equal("user_uuid=" + aliceUUID))
			Expect(reqs[1].query).To(Equal("user_uuid=" + bobUUID))
		})

		It("deletes nothing if any user is unknown", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runUsers(f, stdout, "delete", "alice@example.com", unknownUserAddress, "-y")
			Expect(err).To(MatchError(ContainSubstring("user not found: " + unknownUserAddress)))
			Expect(server.requestsTo(http.MethodDelete, usersPath)).To(BeEmpty())
		})
	})

	Describe("roles", func() {
		It("lists available roles", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "roles", "list")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("detections_analyst"))
			Expect(out).To(ContainSubstring("Falcon Console Guest"))

			reqs := server.requestsTo(http.MethodPost, rolesEntitiesPath)
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].body).To(ContainSubstring(`"ids":["detections_analyst","falcon_console_guest"]`))
		})

		It("grants roles to a user given by email", Label("write"), func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "roles", "grant", "alice@example.com", "detections_analyst")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Granted 1 role(s) to alice@example.com"))

			reqs := server.requestsTo(http.MethodPost, usersRoleAction)
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].body).To(ContainSubstring(`"action":"grant"`))
			Expect(reqs[0].body).To(ContainSubstring(`"uuid":"` + aliceUUID + `"`))
			Expect(reqs[0].body).To(ContainSubstring(`"cid":"` + fixtureCID + `"`))
		})

		It("revokes roles from a user given by UUID", Label("write"), func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			out, err := runUsers(f, stdout, "roles", "revoke", bobUUID, "detections_analyst", "falcon_console_guest")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("Revoked 2 role(s) from bob@example.com"))

			reqs := server.requestsTo(http.MethodPost, usersRoleAction)
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].body).To(ContainSubstring(`"action":"revoke"`))
			Expect(reqs[0].body).To(ContainSubstring(`"uuid":"` + bobUUID + `"`))
		})

		It("requires a user and at least one role", func() {
			server := newRecordingServer(routes)
			defer server.Close()
			f, stdout := newTestFactory(server.Server)

			_, err := runUsers(f, stdout, "roles", "grant", "alice@example.com")
			Expect(err).To(HaveOccurred())
			Expect(server.requestsTo(http.MethodPost, usersRoleAction)).To(BeEmpty())
		})
	})
})
