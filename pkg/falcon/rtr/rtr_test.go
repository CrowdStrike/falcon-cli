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
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	initPath     = "/real-time-response/combined/batch-init-session/v1"
	sessionsPath = "/real-time-response/queries/sessions/v1"
	entitiesPath = "/real-time-response/entities/sessions/GET/v1"
)

var forbidden = map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}}

func TestLevel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		lvl      rtr.Level
		wantName string
		wantOp   string
	}{
		{lvl: rtr.LevelReadOnly, wantName: "read-only", wantOp: "BatchCmd"},
		{lvl: rtr.LevelActiveResponder, wantName: "active-responder", wantOp: "BatchActiveResponderCmd"},
		{lvl: rtr.LevelAdmin, wantName: "admin", wantOp: "BatchAdminCmd"},
	}
	for _, tt := range tests {
		if got := tt.lvl.String(); got != tt.wantName {
			t.Errorf("Level(%d).String() = %q, want %q", int(tt.lvl), got, tt.wantName)
		}
		if got := tt.lvl.Operation(); got != tt.wantOp {
			t.Errorf("%v.Operation() = %q, want %q", tt.lvl, got, tt.wantOp)
		}
	}
	if len(rtr.Levels) != len(tests) {
		t.Errorf("Levels has %d entries, want %d", len(rtr.Levels), len(tests))
	}
}

func TestInitBatch(t *testing.T) {
	t.Parallel()
	var gotQuery string
	var gotBody models.DomainBatchInitSessionRequest
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != initPath {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		falcontest.WriteJSON(t, w, http.StatusCreated, map[string]any{
			"batch_id":  "b1",
			"resources": map[string]any{"aid1": map[string]any{"aid": "aid1", "session_id": "s1"}},
		})
	}))

	id, sessions, err := rtr.InitBatch(t.Context(), c, rtr.InitBatchParams{
		HostIDs: []string{"aid1"}, Timeout: 45 * time.Second, QueueOffline: true,
	})
	if err != nil {
		t.Fatalf("InitBatch() error = %v", err)
	}
	if id != "b1" || sessions["aid1"].SessionID == nil || *sessions["aid1"].SessionID != "s1" {
		t.Errorf("InitBatch() = %q, %v, want b1 with session s1 for aid1", id, sessions)
	}
	if !strings.Contains(gotQuery, "timeout_duration=45s") {
		t.Errorf("query %q missing timeout_duration=45s", gotQuery)
	}
	if len(gotBody.HostIds) != 1 || gotBody.HostIds[0] != "aid1" || gotBody.QueueOffline == nil || !*gotBody.QueueOffline {
		t.Errorf("body = %+v, want host_ids [aid1] and queue_offline true", gotBody)
	}
}

func TestInitBatch_Errors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status int
		body   any
		want   string
	}{
		{name: "forbidden names the scope", status: http.StatusForbidden, body: forbidden, want: string(falcon.ScopeRTRRead)},
		{
			name: "no batch id", status: http.StatusCreated,
			body: map[string]any{"errors": []map[string]any{{"code": 500, "message": "boom"}}},
			want: "no batch session was created: boom (code 500)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				falcontest.WriteJSON(t, w, tt.status, tt.body)
			}))
			_, _, err := rtr.InitBatch(t.Context(), c, rtr.InitBatchParams{HostIDs: []string{"aid1"}, Timeout: time.Second})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("InitBatch() error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestExecute_LevelSelectsEndpoint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		lvl  rtr.Level
		path string
	}{
		{lvl: rtr.LevelReadOnly, path: "/real-time-response/combined/batch-command/v1"},
		{lvl: rtr.LevelActiveResponder, path: "/real-time-response/combined/batch-active-responder-command/v1"},
		{lvl: rtr.LevelAdmin, path: "/real-time-response/combined/batch-admin-command/v1"},
	}
	for _, tt := range tests {
		t.Run(tt.lvl.String(), func(t *testing.T) {
			t.Parallel()
			var gotBody models.DomainBatchExecuteCommandRequest
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != tt.path {
					http.NotFound(w, r)
					return
				}
				if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
					t.Errorf("decode body: %v", err)
				}
				falcontest.WriteJSON(t, w, http.StatusCreated, map[string]any{
					"combined": map[string]any{"resources": map[string]any{
						"aid1": map[string]any{"aid": "aid1", "complete": true, "stdout": "ok"},
					}},
				})
			}))

			got, err := rtr.Execute(t.Context(), c, rtr.ExecuteParams{
				BatchID: "b1", HostIDs: []string{"aid1"}, Level: tt.lvl,
				BaseCommand: "ls", CommandString: "ls C:\\", Timeout: time.Second, Persist: true,
			})
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if got["aid1"].Stdout == nil || *got["aid1"].Stdout != "ok" {
				t.Errorf("Execute() = %v, want stdout ok for aid1", got)
			}
			if *gotBody.BatchID != "b1" || *gotBody.BaseCommand != "ls" || *gotBody.CommandString != "ls C:\\" ||
				!*gotBody.PersistAll || len(gotBody.OptionalHosts) != 1 {
				t.Errorf("body = %+v, want batch b1, ls, persist_all, one optional host", gotBody)
			}
		})
	}
}

func TestExecute_EmptyAndErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		status  int
		body    any
		wantErr string
	}{
		{name: "no results, no errors", status: http.StatusCreated, body: map[string]any{"combined": map[string]any{}}},
		{
			name: "payload errors", status: http.StatusCreated,
			body:    map[string]any{"errors": []map[string]any{{"code": 400, "message": "bad batch"}}},
			wantErr: "BatchAdminCmd: command was not run: bad batch (code 400)",
		},
		{name: "forbidden names the admin scope", status: http.StatusForbidden, body: forbidden, wantErr: string(falcon.ScopeRTRAdminWrite)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				falcontest.WriteJSON(t, w, tt.status, tt.body)
			}))
			got, err := rtr.Execute(t.Context(), c, rtr.ExecuteParams{BatchID: "b1", Level: rtr.LevelAdmin, Timeout: time.Second})
			if tt.wantErr == "" {
				if err != nil || got != nil {
					t.Errorf("Execute() = %v, %v, want nil, nil", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Execute() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestListSessions(t *testing.T) {
	t.Parallel()
	var gotQuery string
	var gotIDs models.MsaIdsRequest
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == sessionsPath:
			gotQuery = r.URL.RawQuery
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{"s1", "s2"}})
		case r.Method == http.MethodPost && r.URL.Path == entitiesPath:
			if err := json.NewDecoder(r.Body).Decode(&gotIDs); err != nil {
				t.Errorf("decode body: %v", err)
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"resources": []map[string]any{{"id": "s1"}, {"id": "s2"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))

	got, _, err := rtr.ListSessions(t.Context(), c, rtr.SessionsParams{Filter: "deleted_at:null", Sort: "created_at.desc", Limit: 5}, nil)
	if err != nil {
		t.Fatalf("ListSessions() error = %v", err)
	}
	if len(got) != 2 || *got[0].ID != "s1" {
		t.Errorf("ListSessions() = %v, want sessions s1, s2", got)
	}
	for _, want := range []string{"limit=5", "offset=0", "filter=deleted_at", "sort=created_at.desc"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if strings.Join(gotIDs.Ids, ",") != "s1,s2" {
		t.Errorf("entities ids = %v, want s1,s2", gotIDs.Ids)
	}
}

func TestListSessions_NoIDsSkipsEntities(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sessionsPath {
			t.Errorf("unexpected request to %s; the entities endpoint returns 500 for empty ids", r.URL.Path)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{}})
	}))

	got, _, err := rtr.ListSessions(t.Context(), c, rtr.SessionsParams{Limit: 10}, nil)
	if err != nil {
		t.Fatalf("ListSessions() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("ListSessions() = %#v, want an empty non-nil slice", got)
	}
}

func TestListSessions_APIError(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusForbidden, forbidden)
	}))

	_, _, err := rtr.ListSessions(t.Context(), c, rtr.SessionsParams{Limit: 10}, nil)
	if err == nil || !strings.Contains(err.Error(), string(falcon.ScopeRTRRead)) {
		t.Errorf("ListSessions() error = %v, want the scope hint", err)
	}
}

func TestErrorMessages(t *testing.T) {
	t.Parallel()
	code := int32(40401)
	msg, bare := " host offline ", "plain"
	got := rtr.ErrorMessages([]*models.MsaAPIError{nil, {Code: &code, Message: &msg}, {Message: &bare}})
	want := []string{"host offline  (code 40401)", "plain"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("ErrorMessages() = %q, want %q", got, want)
	}
}
