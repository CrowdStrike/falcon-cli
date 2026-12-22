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
	"regexp"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
)

var auditRoutes = []route{
	{method: http.MethodGet, path: pathAudit, query: "offset=audit-token-2", fixture: "audit_page2.json"},
	{method: http.MethodGet, path: pathAudit, fixture: "audit_page1.json"},
}

func TestAuditList(t *testing.T) {
	t.Parallel()

	t.Run("first page with a hint for the rest", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, auditRoutes...)

		out, errOut, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--limit", "1")
		if err != nil {
			t.Fatalf("audit list error = %v", err)
		}
		reqs := rec.Requests(pathAudit)
		if len(reqs) != 1 || reqs[0].Query.Has("offset") || reqs[0].Query.Get("with_command_info") != "false" {
			t.Errorf("requests = %+v", reqs)
		}
		if !strings.Contains(out, "audit-sess-0001") || !strings.Contains(out, "source:console") || strings.Contains(out, "COMMANDS") {
			t.Errorf("stdout =\n%s", out)
		}
		if !strings.Contains(errOut, "Showing 1 of 2 matching sessions. Pass --all") {
			t.Errorf("stderr = %q", errOut)
		}
	})

	t.Run("--all follows tokens and --with-commands includes commands", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, auditRoutes...)

		out, errOut, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--limit", "1", "--all", "--with-commands", "--output", "json")
		if err != nil {
			t.Fatalf("audit list error = %v", err)
		}
		reqs := rec.Requests(pathAudit)
		if len(reqs) != 2 || reqs[0].Query.Get("with_command_info") != "true" {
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
		if !strings.Contains(out, "COMMANDS") || !regexp.MustCompile(`audit-sess-0001.*\s2\s*\n`).MatchString(out) {
			t.Errorf("stdout =\n%s", out)
		}
	})

	t.Run("limit above the maximum is rejected first", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, auditRoutes...)

		_, _, err := env.Run(NewRTRCmd(env.Factory), "audit", "list", "--limit", "5000")
		wantErr(t, err, "between 1 and 1000")
		if got := paths(rec); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("403 names the audit scope", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, route{method: http.MethodGet, path: pathAudit, fixture: "forbidden.json", status: http.StatusForbidden})

		_, _, err := env.Run(NewRTRCmd(env.Factory), "audit", "list")
		wantErr(t, err, "Required scope: "+string(falcon.ScopeRTRAuditRead))
	})
}
