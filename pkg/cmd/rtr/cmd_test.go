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
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/cmdtest"
)

const (
	pathBatchInit     = "/real-time-response/combined/batch-init-session/v1"
	pathBatchCmd      = "/real-time-response/combined/batch-command/v1"
	pathBatchAR       = "/real-time-response/combined/batch-active-responder-command/v1"
	pathBatchAdmin    = "/real-time-response/combined/batch-admin-command/v1"
	pathHosts         = "/devices/combined/devices/v1"
	pathSessionsQuery = "/real-time-response/queries/sessions/v1"
	pathSessionsGet   = "/real-time-response/entities/sessions/GET/v1"
	pathScriptsQuery  = "/real-time-response/queries/scripts/v1"
	pathScriptsGet    = "/real-time-response/entities/scripts/v2"
	pathPutFilesQuery = "/real-time-response/queries/put-files/v1"
	pathPutFilesGet   = "/real-time-response/entities/put-files/v2"
	pathAudit         = "/real-time-response-audit/combined/sessions/v1"
)

// route answers method + path with a testdata fixture. When query is set, the
// decoded query string must also contain it. An empty fixture blocks until the
// client gives up, like a host that never answers.
type route struct {
	method  string
	path    string
	query   string
	fixture string
	status  int
}

// newRTREnv serves routes, first match wins; anything else gets HTTP 404.
func newRTREnv(t *testing.T, routes ...route) (*cmdtest.Env, *cmdtest.Recorder) {
	t.Helper()
	rec := cmdtest.NewRecorder(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoded, _ := url.QueryUnescape(r.URL.RawQuery)
		for _, rt := range routes {
			if r.Method != rt.method || r.URL.Path != rt.path || !strings.Contains(decoded, rt.query) {
				continue
			}
			if rt.fixture == "" {
				<-r.Context().Done()
				return
			}
			data, err := os.ReadFile(filepath.Join("testdata", rt.fixture))
			if err != nil {
				t.Errorf("fixture %s: %v", rt.fixture, err)
			}
			status := rt.status
			if status == 0 {
				status = http.StatusOK
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
			return
		}
		http.NotFound(w, r)
	}))
	return cmdtest.NewEnv(t, rec), rec
}

// batchRoutes serves a batch session for aid-0001..3 and cmdPath's command.
func batchRoutes(cmdPath string) []route {
	return []route{
		{method: http.MethodPost, path: pathBatchInit, fixture: "batch_init.json", status: http.StatusCreated},
		{method: http.MethodPost, path: cmdPath, fixture: "batch_cmd.json", status: http.StatusCreated},
		{method: http.MethodGet, path: pathHosts, fixture: "hosts_combined.json"},
	}
}

func paths(rec *cmdtest.Recorder) []string {
	var out []string
	for _, r := range rec.Requests("") {
		out = append(out, r.Path)
	}
	return out
}

// body decodes the JSON body of the first request to path.
func body(t *testing.T, rec *cmdtest.Recorder, path string) map[string]any {
	t.Helper()
	reqs := rec.Requests(path)
	if len(reqs) == 0 {
		t.Fatalf("no request to %s", path)
	}
	var b map[string]any
	if err := json.Unmarshal([]byte(reqs[0].Body), &b); err != nil {
		t.Fatalf("decode %s body: %v", path, err)
	}
	return b
}

// strs converts a decoded JSON array to strings.
func strs(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, _ := e.(string)
		out = append(out, s)
	}
	return out
}

// runResult mirrors the JSON rtr run emits per host.
type runResult struct {
	DeviceID  string   `json:"device_id"`
	SessionID string   `json:"session_id"`
	Status    string   `json:"status"`
	Stdout    string   `json:"stdout"`
	Stderr    string   `json:"stderr"`
	Errors    []string `json:"errors"`
}

func decodeResults(t *testing.T, out string) []runResult {
	t.Helper()
	var results []runResult
	if err := json.Unmarshal([]byte(out), &results); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	return results
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("error = %v, want it to contain %q", err, sub)
	}
}

func TestRun_ReadOnlyOnOneHost(t *testing.T) {
	t.Parallel()
	env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

	out, errOut, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0001", "--command", `ls C:\Windows\Temp`, "--timeout", "45s")
	if err != nil {
		t.Fatalf("run error = %v", err)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want no confirmation notice for one read-only host", errOut)
	}
	if got := paths(rec); !slices.Equal(got, []string{pathBatchInit, pathBatchCmd}) {
		t.Errorf("requests = %v", got)
	}

	if q := rec.Requests(pathBatchInit)[0].Query.Get("timeout_duration"); q != "45s" {
		t.Errorf("init timeout_duration = %q, want 45s", q)
	}
	init := body(t, rec, pathBatchInit)
	if !slices.Equal(strs(init["host_ids"]), []string{"aid-0001"}) || init["queue_offline"] != false {
		t.Errorf("init body = %v", init)
	}
	if q := rec.Requests(pathBatchCmd)[0].Query.Get("timeout_duration"); q != "45s" {
		t.Errorf("command timeout_duration = %q, want 45s", q)
	}
	cmd := body(t, rec, pathBatchCmd)
	if cmd["batch_id"] != "batch-0001" || cmd["base_command"] != "ls" || cmd["command_string"] != `ls C:\Windows\Temp` ||
		!slices.Equal(strs(cmd["optional_hosts"]), []string{"aid-0001"}) {
		t.Errorf("command body = %v", cmd)
	}

	for _, s := range []string{"DEVICE_ID", "aid-0001", "complete", `Directory listing for C:\Windows\Temp Name Type S…`} {
		if !strings.Contains(out, s) {
			t.Errorf("stdout missing %q:\n%s", s, out)
		}
	}
	// Table output is one line per host, so long output is truncated.
	if strings.Contains(out, "file2.tmp") {
		t.Errorf("table output was not truncated:\n%s", out)
	}
}

func TestRun_JSONHasEveryHost(t *testing.T) {
	t.Parallel()
	env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

	out, errOut, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0001,aid-0002,aid-0003", "--command", "ls", "--yes", "--output", "json")
	if err != nil {
		t.Fatalf("run error = %v", err)
	}
	if !strings.Contains(errOut, "Matched 3 host(s).") {
		t.Errorf("stderr = %q", errOut)
	}
	// Hosts that failed to connect are not sent the command.
	if got := strs(body(t, rec, pathBatchCmd)["optional_hosts"]); !slices.Equal(got, []string{"aid-0001", "aid-0002"}) {
		t.Errorf("optional_hosts = %v", got)
	}

	r := decodeResults(t, out)
	if len(r) != 3 {
		t.Fatalf("results = %d, want 3", len(r))
	}
	if r[0].DeviceID != "aid-0001" || r[0].Status != "complete" || r[0].SessionID != "sess-0001" ||
		!strings.Contains(r[0].Stdout, "file1.log  .log  1024\nfile2.tmp") {
		t.Errorf("result 0 = %+v", r[0])
	}
	if r[1].DeviceID != "aid-0002" || r[1].Status != "incomplete" {
		t.Errorf("result 1 = %+v", r[1])
	}
	if r[2].DeviceID != "aid-0003" || r[2].Status != "error" || !slices.ContainsFunc(r[2].Errors, func(e string) bool {
		return strings.Contains(e, "Could not find sensor for aid")
	}) {
		t.Errorf("result 2 = %+v", r[2])
	}
}

func TestRun_JSONL(t *testing.T) {
	t.Parallel()
	env, _ := newRTREnv(t, batchRoutes(pathBatchCmd)...)

	out, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0001", "--host", "aid-0002", "--command", "ls", "--yes", "--output", "jsonl")
	if err != nil {
		t.Fatalf("run error = %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var first runResult
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &first) != nil || first.DeviceID != "aid-0001" {
		t.Errorf("jsonl output =\n%s", out)
	}
}

func TestRun_LevelSelectsEndpoint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		level, command, path string
	}{
		{"read-only", "ps", pathBatchCmd},
		{"active-responder", "kill 1234", pathBatchAR},
		{"admin", "runscript -Raw=```Get-Process```", pathBatchAdmin},
		{"admin", "ls", pathBatchAdmin},
	}
	for _, tt := range tests {
		t.Run(tt.level+" "+tt.command, func(t *testing.T) {
			t.Parallel()
			env, rec := newRTREnv(t, batchRoutes(tt.path)...)

			if _, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0001", "--level", tt.level, "--command", tt.command); err != nil {
				t.Fatalf("run error = %v", err)
			}
			if got := paths(rec); !slices.Equal(got, []string{pathBatchInit, tt.path}) {
				t.Errorf("requests = %v", got)
			}
			if got := body(t, rec, tt.path)["base_command"]; got != strings.Fields(tt.command)[0] {
				t.Errorf("base_command = %v", got)
			}
		})
	}
}

// TestRun_RejectedBeforeAPI covers input checks that must stop a run before
// any session is opened or host queried.
func TestRun_RejectedBeforeAPI(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"command above the level", []string{"--host", "aid-0001", "--command", "kill 1234"}, "requires --level active-responder"},
		{"unknown command", []string{"--host", "aid-0001", "--command", "format c:"}, "unknown RTR command"},
		{"no host or filter", []string{"--command", "ls"}, "host filter"},
		{"host and filter", []string{"--command", "ls", "--host", "a", "--filter", "hostname:'x'"}, "none of the others can be"},
		{"malformed filter", []string{"--filter", "hostname", "--command", "ls"}, "invalid FQL filter"},
		{"timeout above the maximum", []string{"--host", "aid-0001", "--command", "ls", "--timeout", "10m"}, "invalid --timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

			_, _, err := env.Run(NewRTRCmd(env.Factory), append([]string{"run"}, tt.args...)...)
			wantErr(t, err, tt.wantErr)
			if got := paths(rec); len(got) != 0 {
				t.Errorf("requests = %v, want none", got)
			}
		})
	}
}

func TestRun_ConfirmationForSeveralHosts(t *testing.T) {
	t.Parallel()

	t.Run("host list", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

		_, errOut, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0001,aid-0002", "--command", "ls")
		wantErr(t, err, "re-run with --yes")
		if !strings.Contains(errOut, "Matched 2 host(s).") {
			t.Errorf("stderr = %q", errOut)
		}
		if got := paths(rec); len(got) != 0 {
			t.Errorf("requests = %v, want none", got)
		}
	})

	t.Run("filter", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

		_, errOut, err := env.Run(NewRTRCmd(env.Factory), "run", "--filter", "hostname:'web*'", "--command", "ls")
		wantErr(t, err, "re-run with --yes")
		if !strings.Contains(errOut, "Matched 2 host(s).") {
			t.Errorf("stderr = %q", errOut)
		}
		if got := paths(rec); !slices.Equal(got, []string{pathHosts}) {
			t.Errorf("requests = %v, want only the host query", got)
		}

		out, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--filter", "hostname:'web*'", "--command", "ls", "--yes")
		if err != nil {
			t.Fatalf("run --yes error = %v", err)
		}
		if f := rec.Requests(pathHosts)[0].Query.Get("filter"); f != "hostname:'web*'" {
			t.Errorf("host filter = %q", f)
		}
		if got := strs(body(t, rec, pathBatchInit)["host_ids"]); !slices.Equal(got, []string{"aid-0001", "aid-0002"}) {
			t.Errorf("host_ids = %v", got)
		}
		// Hostnames come from the host query at no extra cost.
		for _, h := range []string{"web-win-01", "web-lnx-02"} {
			if !strings.Contains(out, h) {
				t.Errorf("stdout missing %s:\n%s", h, out)
			}
		}
	})
}

func TestRun_QueueOffline(t *testing.T) {
	t.Parallel()
	env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

	if _, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0001", "--command", "ls", "--queue-offline"); err != nil {
		t.Fatalf("run error = %v", err)
	}
	if body(t, rec, pathBatchInit)["queue_offline"] != true || body(t, rec, pathBatchCmd)["persist_all"] != true {
		t.Errorf("queue_offline / persist_all not sent")
	}
}

func TestRun_Failures(t *testing.T) {
	t.Parallel()

	t.Run("403 names the admin scope", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t,
			route{method: http.MethodPost, path: pathBatchInit, fixture: "batch_init.json", status: http.StatusCreated},
			route{method: http.MethodPost, path: pathBatchAdmin, fixture: "forbidden.json", status: http.StatusForbidden},
		)
		_, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0001", "--level", "admin", "--command", "put tool.exe")
		wantErr(t, err, "Required scope: Real Time Response (Admin): Write")
	})

	t.Run("no host connected", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

		out, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0003", "--command", "ls")
		wantErr(t, err, "could not be run on any of the 1 host(s)")
		if !strings.Contains(out, "Could not find sensor for aid") {
			t.Errorf("the per-host result was not printed:\n%s", out)
		}
		if got := paths(rec); !slices.Equal(got, []string{pathBatchInit}) {
			t.Errorf("requests = %v, want no command sent", got)
		}
	})

	t.Run("the API does not answer in time", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t, route{method: http.MethodPost, path: pathBatchInit})

		_, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0001", "--command", "ls", "--timeout", "1s")
		wantErr(t, err, "no response from the Falcon API")
	})

	t.Run("stderr marks the host failed without failing the run", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t,
			route{method: http.MethodPost, path: pathBatchInit, fixture: "batch_init.json", status: http.StatusCreated},
			route{method: http.MethodPost, path: pathBatchCmd, fixture: "batch_cmd_stderr.json", status: http.StatusCreated},
		)
		out, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--host", "aid-0001", "--command", `cat C:\missing.txt`, "--output", "json")
		if err != nil {
			t.Fatalf("run error = %v", err)
		}
		r := decodeResults(t, out)
		if len(r) != 1 || r[0].Status != "failed" || !strings.Contains(r[0].Stderr, "cannot find the file") {
			t.Errorf("results = %+v", r)
		}
	})
}

func TestSessionsList(t *testing.T) {
	t.Parallel()
	env, rec := newRTREnv(t,
		route{method: http.MethodGet, path: pathSessionsQuery, fixture: "sessions_query.json"},
		route{method: http.MethodPost, path: pathSessionsGet, fixture: "sessions_entities.json"},
	)

	out, _, err := env.Run(NewRTRCmd(env.Factory), "sessions", "list", "--filter", "deleted_at:null")
	if err != nil {
		t.Fatalf("sessions list error = %v", err)
	}
	for _, s := range []string{"sess-0001", "web-win-01", "2026-11-30"} {
		if !strings.Contains(out, s) {
			t.Errorf("stdout missing %q:\n%s", s, out)
		}
	}
	if got := strs(body(t, rec, pathSessionsGet)["ids"]); !slices.Equal(got, []string{"sess-0001"}) {
		t.Errorf("ids = %v", got)
	}
}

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
		if q.Get("sort") != "created_timestamp|asc" || q.Get("limit") != "100" {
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

		out, errOut, err := env.Run(NewRTRCmd(env.Factory), "scripts", "get", "script-0001", "nope", "--output", "json")
		if err != nil {
			t.Fatalf("scripts get error = %v", err)
		}
		if strings.Contains(out, "Get-EventLog") || !strings.Contains(errOut, "Not found: nope") {
			t.Errorf("stdout = %s\nstderr = %s", out, errOut)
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
		wantErr(t, err, "Required scope: Real Time Response (Admin): Write")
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

	t.Run("get has no --show-content flag", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t)
		_, _, err := env.Run(NewRTRCmd(env.Factory), "put-files", "get", "pf-0001", "--show-content")
		wantErr(t, err, "unknown flag: --show-content")
	})
}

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
		wantErr(t, err, "Required scope: Real Time Response Audit: Read")
	})
}
