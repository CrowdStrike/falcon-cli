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
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
)

var scriptRoutes = []route{
	// The private query must come first: it only differs by its filter.
	{method: http.MethodGet, path: pathScriptsQuery, query: "permission_type:'private'", fixture: "scripts_private_query.json"},
	{method: http.MethodGet, path: pathScriptsQuery, fixture: "scripts_query.json"},
	{method: http.MethodGet, path: pathScriptsGet, fixture: "scripts_entities.json"},
}

func TestScripts(t *testing.T) {
	t.Parallel()

	t.Run("list keeps only queried IDs and never shows content", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, scriptRoutes...)

		out, _, err := env.Run(NewRTRCmd(env.Factory), "scripts", "list", "--output", "json")
		if err != nil {
			t.Fatalf("scripts list error = %v", err)
		}
		if got := paths(rec); !slices.Equal(got, []string{pathScriptsQuery, pathScriptsGet}) {
			t.Errorf("requests = %v", got)
		}
		q := rec.Requests(pathScriptsQuery)[0].Query
		if q.Get("sort") != "created_timestamp|asc" || q.Get("limit") != "200" {
			t.Errorf("query = %v", q)
		}
		var scripts []map[string]any
		if err := json.Unmarshal([]byte(out), &scripts); err != nil {
			t.Fatalf("stdout is not JSON: %v", err)
		}
		// The entities fixture returns all three; only the two queried IDs are kept.
		if len(scripts) != 2 || scripts[0]["id"] != "script-0001" {
			t.Errorf("scripts = %v", scripts)
		}
		if strings.Contains(out, "Get-EventLog") || strings.Contains(out, `"content"`) {
			t.Errorf("list printed script content:\n%s", out)
		}
	})

	t.Run("list --include-private adds private scripts", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, scriptRoutes...)

		out, _, err := env.Run(NewRTRCmd(env.Factory), "scripts", "list", "--include-private")
		if err != nil {
			t.Fatalf("scripts list error = %v", err)
		}
		if got := paths(rec); !slices.Equal(got, []string{pathScriptsQuery, pathScriptsQuery, pathScriptsGet}) {
			t.Errorf("requests = %v", got)
		}
		for _, s := range []string{"ID", "PERMISSION", "My-Private", "private"} {
			if !strings.Contains(out, s) {
				t.Errorf("stdout missing %q:\n%s", s, out)
			}
		}
		if strings.Contains(out, "do-not-print") {
			t.Errorf("list printed private script content:\n%s", out)
		}
	})

	t.Run("get reports unknown IDs and shows content only on request", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, scriptRoutes...)

		out, _, err := env.Run(NewRTRCmd(env.Factory), "scripts", "get", "script-0001", "nope", "--output", "json")
		if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 IDs did not match any script: nope") {
			t.Fatalf("scripts get error = %v, want ErrIncomplete naming nope", err)
		}
		if strings.Contains(out, "Get-EventLog") || !strings.Contains(out, "script-0001") {
			t.Errorf("stdout = %s, want the found script without its content", out)
		}

		out, _, err = env.Run(NewRTRCmd(env.Factory), "scripts", "get", "script-0001", "--show-content", "--output", "json")
		if err != nil {
			t.Fatalf("scripts get --show-content error = %v", err)
		}
		if !strings.Contains(out, "Get-EventLog -LogName System") {
			t.Errorf("--show-content did not print content:\n%s", out)
		}
	})

	t.Run("403 names the admin scope", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, route{method: http.MethodGet, path: pathScriptsQuery, fixture: "forbidden.json", status: http.StatusForbidden})

		_, _, err := env.Run(NewRTRCmd(env.Factory), "scripts", "list")
		wantErr(t, err, "Required scope: "+string(falcon.ScopeRTRAdminWrite))
	})
}

func TestPutFiles(t *testing.T) {
	t.Parallel()

	t.Run("list shows metadata and never fetches contents", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t,
			route{method: http.MethodGet, path: pathPutFilesQuery, fixture: "put_files_query.json"},
			route{method: http.MethodGet, path: pathPutFilesGet, fixture: "put_files_entities.json"},
		)
		out, _, err := env.Run(NewRTRCmd(env.Factory), "put-files", "list", "--filter", "platform:'windows'")
		if err != nil {
			t.Fatalf("put-files list error = %v", err)
		}
		if !strings.Contains(out, "procdump.exe") || !strings.Contains(out, "412160") {
			t.Errorf("stdout =\n%s", out)
		}
		if f := rec.Requests(pathPutFilesQuery)[0].Query.Get("filter"); f != "platform:'windows'" {
			t.Errorf("filter = %q", f)
		}
		if slices.ContainsFunc(paths(rec), func(p string) bool { return strings.Contains(p, "put-file-contents") }) {
			t.Errorf("list fetched put-file contents")
		}
	})

	t.Run("list fails after one page when more match than the API can list", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t,
			route{method: http.MethodGet, path: pathPutFilesQuery, fixture: "put_files_query_too_many.json"},
			route{method: http.MethodGet, path: pathPutFilesGet, fixture: "put_files_entities.json"},
		)
		out, _, err := env.Run(NewRTRCmd(env.Factory), "put-files", "list")
		if !errors.Is(err, cmdutil.ErrPastMaxResults) {
			t.Fatalf("error = %v, want ErrPastMaxResults", err)
		}
		wantErr(t, err, "about 12000 put-files match and the API can list only the first 10000. Narrow --filter")
		if got := paths(rec); out != "" || !slices.Equal(got, []string{pathPutFilesQuery}) {
			t.Errorf("stdout = %q, requests = %v; want nothing after one query", out, got)
		}
	})

	t.Run("get has no --show-content flag", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t)
		_, _, err := env.Run(NewRTRCmd(env.Factory), "put-files", "get", "pf-0001", "--show-content")
		wantErr(t, err, "unknown flag: --show-content")
	})
}
