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

package rtr

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
)

var auditRoutes = []route{
	{method: http.MethodGet, path: pathAudit, query: "offset=audit-token-2", fixture: "audit_page2.json"},
	{method: http.MethodGet, path: pathAudit, fixture: "audit_page1.json"},
}

func TestAuditList(t *testing.T) {
	t.Parallel()

	t.Run("a terminal gets the hint for the rest", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, auditRoutes...)
		env.Factory.IOStreams.SetStdoutTTY(true)

		out, errOut, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--limit", "1")
		if err != nil {
			t.Fatalf("audit list error = %v", err)
		}
		reqs := rec.Requests(pathAudit)
		if len(reqs) != 1 || reqs[0].Query.Has("offset") || reqs[0].Query.Get("limit") != "1" || reqs[0].Query.Get("with_command_info") != "false" {
			t.Errorf("requests = %+v", reqs)
		}
		if !strings.Contains(out, "audit-sess-0001") || !strings.Contains(out, "source:console") || strings.Contains(out, "COMMANDS") {
			t.Errorf("stdout =\n%s", out)
		}
		if errOut != "Showing 1 of about 2 sessions. Use --limit for more, or --all for every one.\n" {
			t.Errorf("stderr = %q", errOut)
		}
	})

	t.Run("an AI agent gets the hint in a pipe, and stdout only the data", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, auditRoutes...)
		env.Factory.IOStreams.SetAgent(true)

		out, errOut, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--limit", "1", "--output", "jsonl")
		if err != nil {
			t.Fatalf("audit list error = %v", err)
		}
		if strings.Count(out, "\n") != 1 || strings.Contains(out, "Showing") {
			t.Errorf("stdout = %q, want one session and no note", out)
		}
		if errOut != "Showing 1 of about 2 sessions. Use --limit for more, or --all for every one.\n" {
			t.Errorf("stderr = %q", errOut)
		}
	})

	t.Run("an AI agent gets no hint with --all", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, auditRoutes...)
		env.Factory.IOStreams.SetAgent(true)

		_, errOut, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--all")
		if err != nil || errOut != "" {
			t.Errorf("audit list error = %v, stderr = %q; want none", err, errOut)
		}
	})

	t.Run("a pipe gets no hint", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, auditRoutes...)

		_, errOut, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--limit", "1")
		if err != nil || errOut != "" {
			t.Errorf("audit list error = %v, stderr = %q; want none", err, errOut)
		}
	})

	t.Run("the default is the page size", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, auditRoutes...)

		if _, _, err := env.Run(NewRTRCmd(env.Factory), "audit", "list"); err != nil {
			t.Fatalf("audit list error = %v", err)
		}
		// The fixture's first page has one session and a token, so the walk
		// asks the second page for the 29 it still needs.
		reqs := rec.Requests(pathAudit)
		if len(reqs) != 2 || reqs[0].Query.Get("limit") != "30" || reqs[1].Query.Get("limit") != "29" {
			t.Errorf("requests = %+v, want limits 30 and 29", reqs)
		}
	})

	t.Run("--limit above one page follows the token", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, auditRoutes...)

		out, _, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--limit", "5000", "--output", "jsonl")
		if err != nil {
			t.Fatalf("audit list error = %v", err)
		}
		reqs := rec.Requests(pathAudit)
		if len(reqs) != 2 || reqs[0].Query.Get("limit") != "1000" || reqs[1].Query.Get("offset") != "audit-token-2" {
			t.Errorf("requests = %+v, want limit 1000, then the token", reqs)
		}
		if n := strings.Count(out, "\n"); n != 2 {
			t.Errorf("stdout has %d sessions, want 2", n)
		}
	})

	t.Run("--all follows tokens and --with-commands includes commands", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, auditRoutes...)
		env.Factory.IOStreams.SetStdoutTTY(true)

		out, errOut, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--all", "--with-commands", "--output", "json")
		if err != nil {
			t.Fatalf("audit list error = %v", err)
		}
		reqs := rec.Requests(pathAudit)
		if len(reqs) != 2 || reqs[0].Query.Get("with_command_info") != "true" || reqs[0].Query.Get("limit") != "1000" {
			t.Errorf("requests = %+v", reqs)
		}
		if errOut != "" {
			t.Errorf("stderr = %q, want no hint with --all", errOut)
		}
		var sessions []map[string]any
		if err := json.Unmarshal([]byte(out), &sessions); err != nil {
			t.Fatalf("stdout is not JSON: %v", err)
		}
		if len(sessions) != 2 || sessions[1]["id"] != "audit-sess-0002" || !strings.Contains(out, `ls C:\\Users`) {
			t.Errorf("sessions = %v", sessions)
		}
	})

	t.Run("--with-commands adds a command count column", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, auditRoutes...)

		out, _, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--limit", "1", "--with-commands")
		if err != nil {
			t.Fatalf("audit list error = %v", err)
		}
		if !strings.Contains(out, "COMMANDS") || !regexp.MustCompile(`\s2\s+audit-sess-0001\s*\n`).MatchString(out) {
			t.Errorf("stdout =\n%s", out)
		}
	})

	for _, tt := range []struct {
		args    []string
		wantErr string
	}{
		{[]string{"--all", "--limit", "5"}, "--all and --limit can't be used together"},
		{[]string{"--limit", "0"}, "--limit must be a positive number"},
		{[]string{"--offset", "tok"}, "unknown flag: --offset"},
		{[]string{"--max-results", "5"}, "unknown flag: --max-results"},
	} {
		t.Run(strings.Join(tt.args, " ")+" is rejected first", func(t *testing.T) {
			t.Parallel()
			env, rec := newRTREnv(t, auditRoutes...)

			out, _, err := env.Run(NewRTRCmd(env.Factory), append([]string{"audit", "list"}, tt.args...)...)
			wantErr(t, err, tt.wantErr)
			if got := paths(rec); len(got) != 0 || out != "" {
				t.Errorf("requests = %v, stdout = %q; want none", got, out)
			}
		})
	}

	t.Run("a --limit above the old 1000 cap is the number of sessions", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, auditRoutes...)

		if _, _, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--limit", "5000"); err != nil {
			t.Errorf("audit list error = %v", err)
		}
	})

	t.Run("a transient failure on a later page is retried", func(t *testing.T) {
		t.Parallel()
		// The fixtures link page 1 to page 2 with the next token audit-token-2.
		fixture := func(offset string) string {
			if offset == "" {
				return "audit_page1.json"
			}
			return "audit_page2.json"
		}
		var mu sync.Mutex
		failed := false
		rec := cmdtest.NewRecorder(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			offset := r.URL.Query().Get("offset")
			mu.Lock()
			fail := offset == "audit-token-2" && !failed
			failed = failed || fail
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if fail {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":[{"code":400,"message":"could not list active sessions"}]}`))
				return
			}
			data, err := os.ReadFile(filepath.Join("testdata", fixture(offset)))
			if err != nil {
				t.Errorf("fixture for offset %q: %v", offset, err)
			}
			_, _ = w.Write(data)
		}))
		env := cmdtest.NewEnv(t, rec)

		out, _, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--all", "--output", "jsonl")
		if err != nil {
			t.Fatalf("audit list error = %v", err)
		}
		if n := strings.Count(out, "\n"); n != 2 {
			t.Errorf("stdout has %d sessions, want 2", n)
		}
		if n := len(rec.Requests(pathAudit)); n != 3 {
			t.Errorf("requests = %d, want 3 (page 1, a failed page 2, page 2 again)", n)
		}
	})

	t.Run("403 names the audit scope", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, route{method: http.MethodGet, path: pathAudit, fixture: "forbidden.json", status: http.StatusForbidden})

		_, _, err := env.Run(NewRTRCmd(env.Factory), "audit", "list")
		wantErr(t, err, "Required scope: "+string(falcon.ScopeRTRAuditRead))
	})
}
