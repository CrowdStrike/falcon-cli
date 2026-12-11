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

package rtr_test

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
)

const auditPath = "/real-time-response-audit/combined/sessions/v1"

// auditServer answers each audit request with the next response in order and
// records the query of each request.
type auditServer struct {
	t         *testing.T
	responses []auditResponse

	mu      sync.Mutex
	queries []url.Values
}

type auditResponse struct {
	status int
	body   any
}

func (s *auditServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != auditPath {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	n := len(s.queries)
	s.queries = append(s.queries, r.URL.Query())
	s.mu.Unlock()
	if n >= len(s.responses) {
		s.t.Errorf("unexpected audit request %d: %s", n+1, r.URL.RawQuery)
		http.Error(w, "unexpected", http.StatusTeapot)
		return
	}
	falcontest.WriteJSON(s.t, w, s.responses[n].status, s.responses[n].body)
}

func auditBody(next string, total int, ids ...string) any {
	res := make([]map[string]any, len(ids))
	for i, id := range ids {
		res[i] = map[string]any{"id": id, "hostname": "h-" + id, "user_id": "u"}
	}
	return map[string]any{
		"meta":      map[string]any{"pagination": map[string]any{"next": next, "total": total}},
		"resources": res,
	}
}

func sessionIDs(r rtr.AuditResult) string {
	ids := make([]string, len(r.Sessions))
	for i, s := range r.Sessions {
		ids[i] = falcon.Deref(s.ID)
	}
	return strings.Join(ids, ",")
}

func TestListAudit_FirstPage(t *testing.T) {
	t.Parallel()
	s := &auditServer{t: t, responses: []auditResponse{{http.StatusOK, auditBody("tok-2", 5, "s1", "s2")}}}
	c := falcontest.NewClient(t, s)

	got, err := rtr.ListAudit(t.Context(), c, rtr.AuditParams{
		Filter: "hostname:'web'", Sort: "created_at|desc", Limit: 2, WithCommands: true,
	})
	if err != nil {
		t.Fatalf("ListAudit() error = %v", err)
	}
	if sessionIDs(got) != "s1,s2" || !got.More || got.Total != 5 {
		t.Errorf("ListAudit() = %s, More %v, Total %d, want s1,s2, true, 5", sessionIDs(got), got.More, got.Total)
	}
	q := s.queries[0]
	for key, want := range map[string]string{
		"filter": "hostname:'web'", "sort": "created_at|desc", "limit": "2", "with_command_info": "true",
	} {
		if q.Get(key) != want {
			t.Errorf("query %s = %q, want %q", key, q.Get(key), want)
		}
	}
	// A numeric offset is rejected by the API, so the first page sends none.
	if q.Has("offset") {
		t.Errorf("first page sent offset=%q, want none", q.Get("offset"))
	}
}

func TestListAudit_AllFollowsTokens(t *testing.T) {
	t.Parallel()
	s := &auditServer{t: t, responses: []auditResponse{
		{http.StatusOK, auditBody("tok-2", 3, "s1", "s2")},
		{http.StatusOK, auditBody("", 3, "s3")},
	}}
	c := falcontest.NewClient(t, s)

	got, err := rtr.ListAudit(t.Context(), c, rtr.AuditParams{Limit: 2, All: true})
	if err != nil {
		t.Fatalf("ListAudit() error = %v", err)
	}
	if sessionIDs(got) != "s1,s2,s3" || got.More {
		t.Errorf("ListAudit() = %s, More %v, want s1,s2,s3 and no more", sessionIDs(got), got.More)
	}
	if got := s.queries[1].Get("offset"); got != "tok-2" {
		t.Errorf("second page offset = %q, want the token tok-2", got)
	}
}

func TestListAudit_EmptyResult(t *testing.T) {
	t.Parallel()
	s := &auditServer{t: t, responses: []auditResponse{{http.StatusOK, map[string]any{"resources": []any{}}}}}
	c := falcontest.NewClient(t, s)

	got, err := rtr.ListAudit(t.Context(), c, rtr.AuditParams{Limit: 10})
	if err != nil {
		t.Fatalf("ListAudit() error = %v", err)
	}
	if got.Sessions == nil || len(got.Sessions) != 0 || got.More {
		t.Errorf("ListAudit() = %+v, want an empty non-nil result", got)
	}
}

func transient(status int) auditResponse {
	return auditResponse{status, map[string]any{
		"errors": []map[string]any{{"code": 500, "message": "could not list active sessions"}},
	}}
}

func TestListAudit_RetriesTransientFailure(t *testing.T) {
	t.Parallel()
	s := &auditServer{t: t, responses: []auditResponse{
		transient(http.StatusInternalServerError),
		transient(http.StatusOK),
		{http.StatusOK, auditBody("", 1, "s1")},
	}}
	c := falcontest.NewClient(t, s)

	got, err := rtr.ListAudit(t.Context(), c, rtr.AuditParams{Limit: 10})
	if err != nil {
		t.Fatalf("ListAudit() error = %v", err)
	}
	if sessionIDs(got) != "s1" || len(s.queries) != 3 {
		t.Errorf("ListAudit() = %s after %d requests, want s1 after 3", sessionIDs(got), len(s.queries))
	}
}

func TestListAudit_GivesUpAfterRetries(t *testing.T) {
	t.Parallel()
	s := &auditServer{t: t, responses: []auditResponse{
		transient(http.StatusInternalServerError),
		transient(http.StatusInternalServerError),
		transient(http.StatusInternalServerError),
	}}
	c := falcontest.NewClient(t, s)

	_, err := rtr.ListAudit(t.Context(), c, rtr.AuditParams{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "RTRAuditSessions: Falcon API server error") {
		t.Errorf("ListAudit() error = %v, want the server error hint", err)
	}
	if len(s.queries) != 3 {
		t.Errorf("requests = %d, want 3", len(s.queries))
	}
}

func TestListAudit_Errors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		resp auditResponse
		want string
	}{
		{name: "forbidden names the audit scope", resp: auditResponse{http.StatusForbidden, forbidden}, want: "Real Time Response Audit: Read"},
		{
			name: "bad request keeps the API message",
			resp: auditResponse{http.StatusBadRequest, map[string]any{
				"errors": []map[string]any{{"code": 400, "message": "Permission denied for FQL expression"}},
			}},
			want: "Permission denied for FQL expression",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := &auditServer{t: t, responses: []auditResponse{tt.resp}}
			c := falcontest.NewClient(t, s)

			_, err := rtr.ListAudit(t.Context(), c, rtr.AuditParams{Limit: 10})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("ListAudit() error = %v, want it to contain %q", err, tt.want)
			}
			if code, ok := falcon.StatusCode(errors.Unwrap(err)); ok && code != tt.resp.status {
				t.Errorf("status = %d, want %d", code, tt.resp.status)
			}
			if len(s.queries) != 1 {
				t.Errorf("requests = %d, want 1 (no retry)", len(s.queries))
			}
		})
	}
}
