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
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// TestAbortedIsCancel checks that declining the prompt is a cancellation,
// which the CLI turns into its cancel exit code.
func TestAbortedIsCancel(t *testing.T) {
	t.Parallel()
	if !errors.Is(errAborted, cmdutil.ErrCancel) {
		t.Errorf("errAborted = %v, want it to match cmdutil.ErrCancel", errAborted)
	}
}

func TestTargetsFromIDs(t *testing.T) {
	t.Parallel()
	got, err := targetsFromIDs([]string{" a ", "b", "a", ""})
	if err != nil {
		t.Fatalf("targetsFromIDs: %v", err)
	}
	if len(got) != 2 || got[0].DeviceID != "a" || got[1].DeviceID != "b" {
		t.Errorf("targetsFromIDs = %+v, want [a b]", got)
	}

	if _, err := targetsFromIDs([]string{" ", ""}); err == nil {
		t.Error("targetsFromIDs with only blanks: want error")
	}
}

func TestValidateTimeout(t *testing.T) {
	t.Parallel()
	tests := []struct {
		d       time.Duration
		wantErr bool
	}{
		{d: time.Second},
		{d: 30 * time.Second},
		{d: 5 * time.Minute},
		{d: 500 * time.Millisecond, wantErr: true},
		{d: 6 * time.Minute, wantErr: true},
		{d: 0, wantErr: true},
	}
	for _, tt := range tests {
		if err := validateTimeout(tt.d); (err != nil) != tt.wantErr {
			t.Errorf("validateTimeout(%s) error = %v, wantErr %v", tt.d, err, tt.wantErr)
		}
	}
}

func TestClientDeadline(t *testing.T) {
	t.Parallel()
	tests := []struct {
		timeout time.Duration
		want    time.Duration
	}{
		{timeout: 4 * time.Second, want: 6 * time.Second},
		{timeout: 30 * time.Second, want: 40 * time.Second},
		{timeout: 5 * time.Minute, want: 5*time.Minute + 10*time.Second},
	}
	for _, tt := range tests {
		if got := clientDeadline(tt.timeout); got != tt.want {
			t.Errorf("clientDeadline(%s) = %s, want %s", tt.timeout, got, tt.want)
		}
	}
}

func TestApplyCommandResultsAndStatus(t *testing.T) {
	t.Parallel()
	byID := map[string]*hostResult{
		"done":    {DeviceID: "done"},
		"partial": {DeviceID: "partial"},
		"failed":  {DeviceID: "failed"},
		"stderr":  {DeviceID: "stderr"},
		"blank":   {DeviceID: "blank"},
		"queued":  {DeviceID: "queued", OfflineQueued: true},
	}
	resources := map[string]models.DomainMultiStatusSensorResponse{
		"done": {
			Aid: falcon.Ptr("done"), Complete: falcon.Ptr(true),
			Stdout: falcon.Ptr("line1\nline2"), Stderr: falcon.Ptr(""),
		},
		"partial": {Aid: falcon.Ptr("partial"), Complete: falcon.Ptr(false)},
		"failed": {
			Aid: falcon.Ptr("failed"), Complete: falcon.Ptr(true),
			Errors: []*models.MsaAPIError{{Code: falcon.Ptr(int32(40401)), Message: falcon.Ptr("host is offline")}},
		},
		"stderr": {
			Aid: falcon.Ptr("stderr"), Complete: falcon.Ptr(true),
			Stderr: falcon.Ptr("Access is denied."),
		},
		"blank":   {Aid: falcon.Ptr("blank"), Complete: falcon.Ptr(true), Stderr: falcon.Ptr(" \n")},
		"unknown": {Aid: falcon.Ptr("unknown"), Complete: falcon.Ptr(true)},
	}
	applyCommandResults(byID, resources)

	want := map[string]string{
		"done":    statusComplete,
		"partial": statusIncomplete,
		"failed":  statusError,
		"stderr":  statusFailed,
		"blank":   statusComplete,
		"queued":  statusQueued,
	}
	for id, status := range want {
		if got := resultStatus(byID[id]); got != status {
			t.Errorf("resultStatus(%s) = %q, want %q", id, got, status)
		}
	}
	if byID["done"].Stdout != "line1\nline2" {
		t.Errorf("stdout = %q, want the full output", byID["done"].Stdout)
	}
	if got := byID["failed"].Errors; len(got) != 1 || got[0] != "host is offline (code 40401)" {
		t.Errorf("errors = %q", got)
	}
}

func TestRunOutcome(t *testing.T) {
	t.Parallel()

	hosts := func(statuses ...string) []*hostResult {
		r := make([]*hostResult, len(statuses))
		for i, st := range statuses {
			r[i] = &hostResult{Status: st}
		}
		return r
	}
	tests := []struct {
		name        string
		results     []*hostResult
		wantErr     string // empty means success
		wantPartial bool
	}{
		{name: "all complete", results: hosts(statusComplete, statusComplete)},
		{name: "queued counts as success", results: hosts(statusComplete, statusQueued)},
		{name: "one failed", results: hosts(statusComplete, statusFailed), wantErr: "completed on 1 of 2 host(s) (1 failed)", wantPartial: true},
		{
			name: "mixed", results: hosts(statusComplete, statusError, statusIncomplete, statusFailed),
			wantErr: "completed on 1 of 4 host(s) (1 error, 1 failed, 1 incomplete)", wantPartial: true,
		},
		{name: "every host errored", results: hosts(statusError, statusError), wantErr: "could not be run on any of the 2 host(s)"},
		{name: "none completed", results: hosts(statusIncomplete, statusError), wantErr: "did not complete on any of the 2 host(s) (1 error, 1 incomplete)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := runOutcome(tt.results)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("runOutcome() = %v, want nil", err)
				}
				return
			}
			wantErr(t, err, tt.wantErr)
			if got := errors.Is(err, cmdutil.ErrIncomplete); got != tt.wantPartial {
				t.Errorf("errors.Is(ErrIncomplete) = %v, want %v", got, tt.wantPartial)
			}
		})
	}
}

func TestRunTableRowFlattensOutput(t *testing.T) {
	t.Parallel()
	row := runTableDef.RowFunc(&hostResult{
		DeviceID: "aid", Hostname: "web-1", Status: statusError,
		Stdout: "a\n  b\tc\n", Stderr: "warn", Errors: []string{"boom"},
	})
	want := []string{"aid", "web-1", statusError, "a b c", "boom warn"}
	if strings.Join(row, "|") != strings.Join(want, "|") {
		t.Errorf("row = %q, want %q", row, want)
	}
}

// batchRoutes serves a batch session for aid-0001..3 and cmdPath's command.
func batchRoutes(cmdPath string) []route {
	return []route{
		{method: http.MethodPost, path: pathBatchInit, fixture: "batch_init.json", status: http.StatusCreated},
		{method: http.MethodPost, path: cmdPath, fixture: "batch_cmd.json", status: http.StatusCreated},
		{method: http.MethodGet, path: pathHosts, fixture: "hosts_combined.json"},
	}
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

func TestRun_ReadOnlyOnOneHost(t *testing.T) {
	t.Parallel()
	env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

	out, errOut, err := env.Run(NewRTRCmd(env.Factory), "run", "--yes", "aid-0001", "--command", `ls C:\Windows\Temp`, "--timeout", "45s")
	if err != nil {
		t.Fatalf("run error = %v", err)
	}
	if errOut != "Matched 1 host(s).\n" {
		t.Errorf("stderr = %q, want only the matched-host count", errOut)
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

	out, errOut, err := env.Run(NewRTRCmd(env.Factory), "run", "aid-0001", "aid-0002", "aid-0003", "--command", "ls", "--yes", "--output", "json")
	wantIncomplete(t, err, "completed on 1 of 3 host(s) (1 error, 1 incomplete)")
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

	out, _, err := env.Run(NewRTRCmd(env.Factory), "run", "aid-0001", "aid-0002", "--command", "ls", "--yes", "--output", "jsonl")
	wantIncomplete(t, err, "completed on 1 of 2 host(s) (1 incomplete)")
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

			if _, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--yes", "aid-0001", "--level", tt.level, "--command", tt.command); err != nil {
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
// TestRun_Stdin checks that "-" reads device IDs from stdin, and that a run
// from stdin needs --yes, because the terminal can't answer the prompt.
func TestRun_Stdin(t *testing.T) {
	t.Parallel()
	env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader("aid-0001\n"))
	_, _, err := env.Run(NewRTRCmd(env.Factory), "run", "-", "--command", "ls")
	wantErr(t, err, "--yes")
	if got := paths(rec); len(got) != 0 {
		t.Errorf("requests = %v, want none", got)
	}

	env, _ = newRTREnv(t, batchRoutes(pathBatchCmd)...)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader("aid-0001\n"))
	out, _, err := env.Run(NewRTRCmd(env.Factory), "run", "-", "--command", "ls", "--yes", "--output", "json")
	if err != nil || !strings.Contains(out, "aid-0001") {
		t.Fatalf("run - --yes = %q, %v; want a result for aid-0001", out, err)
	}
}

func TestRun_RejectedBeforeAPI(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"command above the level", []string{"aid-0001", "--command", "kill 1234"}, "requires --level active-responder"},
		{"unknown command", []string{"aid-0001", "--command", "format c:"}, "unknown RTR command"},
		{"no host or filter", []string{"--command", "ls"}, `specify at least one device ID, "-" to read them from stdin, or --filter`},
		{"host and filter", []string{"--command", "ls", "a", "--filter", "hostname:'x'"}, "specify device IDs or --filter, not both"},
		{"old --host flag", []string{"--host", "aid-0001", "--command", "ls"}, "unknown flag: --host"},
		{"dash with IDs", []string{"aid-0001", "-", "--command", "ls"}, `"-" reads device IDs from stdin`},
		{"malformed filter", []string{"--filter", "hostname", "--command", "ls"}, "invalid FQL filter"},
		{"timeout above the maximum", []string{"aid-0001", "--command", "ls", "--timeout", "10m"}, "invalid --timeout"},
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

// TestRun_Confirmation checks that every run needs a prompt or --yes, and
// that a script without --yes is refused before any request, the host query
// included.
func TestRun_Confirmation(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{
		"one host":  {"aid-0001"},
		"host list": {"aid-0001", "aid-0002"},
		"filter":    {"--filter", "hostname:'web*'"},
	} {
		t.Run(name+" without --yes", func(t *testing.T) {
			t.Parallel()
			env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

			_, _, err := env.Run(NewRTRCmd(env.Factory), append([]string{"run", "--command", "ls"}, args...)...)
			wantErr(t, err, "re-run with --yes")
			if got := paths(rec); len(got) != 0 {
				t.Errorf("requests = %v, want none", got)
			}
		})
	}

	t.Run("dry run lists the hosts and runs nothing", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

		out, errOut, err := env.Run(NewRTRCmd(env.Factory), "run", "--filter", "hostname:'web*'", "--command", "ls", "--dry-run")
		if err != nil {
			t.Fatalf("run --dry-run error = %v", err)
		}
		if !strings.Contains(errOut, "Matched 2 host(s).") {
			t.Errorf("stderr = %q", errOut)
		}
		for _, want := range []string{`Would run "ls" at level read-only on 2 host(s)`, "aid-0001 (web-win-01)", "aid-0002 (web-lnx-02)"} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout missing %q:\n%s", want, out)
			}
		}
		if got := paths(rec); !slices.Equal(got, []string{pathHosts}) {
			t.Errorf("requests = %v, want only the host query", got)
		}
	})

	t.Run("filter with --yes", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

		_, errOut, err := env.Run(NewRTRCmd(env.Factory), "run", "--filter", "hostname:'web*'", "--command", "ls")
		wantErr(t, err, "re-run with --yes")
		if errOut != "" {
			t.Errorf("stderr = %q, want nothing before the refusal", errOut)
		}

		out, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--filter", "hostname:'web*'", "--command", "ls", "--yes")
		wantIncomplete(t, err, "completed on 1 of 2 host(s)")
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

	if _, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--yes", "aid-0001", "--command", "ls", "--queue-offline"); err != nil {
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
		_, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--yes", "aid-0001", "--level", "admin", "--command", "put tool.exe")
		wantErr(t, err, "Required scope: "+string(falcon.ScopeRTRAdminWrite))
	})

	t.Run("no host connected", func(t *testing.T) {
		t.Parallel()
		env, rec := newRTREnv(t, batchRoutes(pathBatchCmd)...)

		out, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--yes", "aid-0003", "--command", "ls")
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

		_, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--yes", "aid-0001", "--command", "ls", "--timeout", "1s")
		wantErr(t, err, "no response from the Falcon API")
	})

	t.Run("stderr marks the host failed and fails the run", func(t *testing.T) {
		t.Parallel()
		env, _ := newRTREnv(t,
			route{method: http.MethodPost, path: pathBatchInit, fixture: "batch_init.json", status: http.StatusCreated},
			route{method: http.MethodPost, path: pathBatchCmd, fixture: "batch_cmd_stderr.json", status: http.StatusCreated},
		)
		out, _, err := env.Run(NewRTRCmd(env.Factory), "run", "--yes", "aid-0001", "--command", `cat C:\missing.txt`, "--output", "json")
		wantErr(t, err, "did not complete on any of the 1 host(s) (1 failed)")
		if errors.Is(err, cmdutil.ErrIncomplete) {
			t.Error("a run where no host completed is not a partial result")
		}
		r := decodeResults(t, out)
		if len(r) != 1 || r[0].Status != "failed" || !strings.Contains(r[0].Stderr, "cannot find the file") {
			t.Errorf("results = %+v", r)
		}
	})
}

// TestRun_ReadOnlyMode checks which levels read-only mode lets rtr run use:
// read-only, its default, and any level with --dry-run.
func TestRun_ReadOnlyMode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		args        []string
		wantRefused bool
	}{
		{args: nil},
		{args: []string{"--level", "read-only"}},
		{args: []string{"--level", "Read-Only"}},
		{args: []string{"--level", "active-responder"}, wantRefused: true},
		{args: []string{"--level", "admin"}, wantRefused: true},
		{args: []string{"--level", "admin", "--dry-run"}},
		// An invalid level is refused too; without read-only mode, runRun
		// reports it.
		{args: []string{"--level", "bogus"}, wantRefused: true},
	}
	for _, tt := range tests {
		env, _ := newRTREnv(t)
		cmd := NewCmdRun(env.Factory)
		if err := cmd.ParseFlags(tt.args); err != nil {
			t.Fatal(err)
		}
		err := cmdutil.CheckReadOnly(cmd)
		if got := errors.Is(err, cmdutil.ErrReadOnly); got != tt.wantRefused {
			t.Errorf("CheckReadOnly with %v = %v, want refused = %v", tt.args, err, tt.wantRefused)
		}
	}
}
