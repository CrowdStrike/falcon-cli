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

package hosts

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestList(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		tty        bool
		agent      bool
		args       []string
		wantOut    []string
		notOut     []string
		wantErrOut []string // empty means stderr must be empty
	}{
		{
			name:       "terminal: table on stdout, hint on stderr",
			tty:        true,
			args:       []string{"--limit", "2"},
			wantOut:    []string{"DEVICE_ID", "web-01", "WIN-07", "contained"},
			notOut:     []string{nextCursor, "Showing"},
			wantErrOut: []string{"Showing 2 of about 5 hosts. Use --limit for more, or --all for every one."},
		},
		{
			name:       "terminal: no token anywhere",
			tty:        true,
			args:       []string{"--output", "csv", "--columns", "hostname,status", "--limit", "2"},
			wantOut:    []string{"HOSTNAME,STATUS\n", "WIN-07,contained\n"},
			notOut:     []string{nextCursor},
			wantErrOut: []string{"Showing 2 of about 5 hosts"},
		},
		{
			name:       "agent: json on stdout, hint on stderr",
			agent:      true,
			args:       []string{"--output", "json", "--limit", "2"},
			wantOut:    []string{`"hostname": "web-01"`},
			notOut:     []string{nextCursor, "Showing"},
			wantErrOut: []string{"Showing 2 of about 5 hosts. Use --limit for more, or --all for every one."},
		},
		{
			name:    "agent: no hint with --all",
			agent:   true,
			args:    []string{"--output", "json", "--all"},
			wantOut: []string{`"hostname": "web-01"`},
			notOut:  []string{"Showing"},
		},
		{
			name:    "pipe: no hint",
			args:    []string{"--limit", "2"},
			wantOut: []string{"DEVICE_ID", "web-01", "WIN-07"},
			notOut:  []string{nextCursor, "Showing"},
		},
		{
			name:    "pipe: json has no hint",
			args:    []string{"--output", "json", "--limit", "2"},
			wantOut: []string{`"hostname": "web-01"`},
			notOut:  []string{nextCursor, "Showing"},
		},
		{
			name:    "client-side grep",
			args:    []string{"--grep", "contained", "--columns", "hostname", "--limit", "2"},
			wantOut: []string{"WIN-07"},
			notOut:  []string{"web-01"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, _ := newHostsEnv(t)
			env.Factory.IOStreams.SetStdoutTTY(tt.tty)
			env.Factory.IOStreams.SetAgent(tt.agent)

			out, errOut, err := env.Run(NewHostsCmd(env.Factory), append([]string{"list"}, tt.args...)...)
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			for _, s := range tt.wantOut {
				if !strings.Contains(out, s) {
					t.Errorf("stdout missing %q:\n%s", s, out)
				}
			}
			for _, s := range tt.notOut {
				if strings.Contains(out, s) {
					t.Errorf("stdout contains %q:\n%s", s, out)
				}
			}
			if len(tt.wantErrOut) == 0 && errOut != "" {
				t.Errorf("stderr = %q, want empty", errOut)
			}
			for _, s := range tt.wantErrOut {
				if !strings.Contains(errOut, s) {
					t.Errorf("stderr missing %q:\n%s", s, errOut)
				}
			}
		})
	}
}

func TestList_JSONIsTheFullRecord(t *testing.T) {
	t.Parallel()
	env, _ := newHostsEnv(t)

	out, _, err := env.Run(NewHostsCmd(env.Factory), "list", "--output", "json", "--limit", "2")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	var devices []map[string]any
	if err := json.Unmarshal([]byte(out), &devices); err != nil {
		t.Fatalf("stdout is not a JSON array: %v\n%s", err, out)
	}
	if len(devices) != 2 || devices[0]["kernel_version"] != "5.15.0" {
		t.Errorf("devices = %v, want 2 full records", devices)
	}
}

// TestList_FollowsTheTokenItself checks that a --limit or --all larger than
// one page makes the command fetch the next page with the API's token. The
// fake reports 5 matches but serves 4, so only --limit gets a hint: --all
// returned everything there was.
func TestList_FollowsTheTokenItself(t *testing.T) {
	t.Parallel()
	tests := []struct {
		args       []string
		wantErrOut string
	}{
		{[]string{"--limit", "4"}, "Showing 4 of about 5 hosts."},
		{[]string{"--all"}, ""},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			env, rec := newHostsEnv(t)
			env.Factory.IOStreams.SetStdoutTTY(true)

			out, errOut, err := env.Run(NewHostsCmd(env.Factory), append([]string{"list", "--output", "jsonl"}, tt.args...)...)
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			if n := strings.Count(out, "\n"); n != 4 {
				t.Errorf("stdout has %d records, want 4 from two pages", n)
			}
			reqs := rec.Requests(combinedPath)
			if len(reqs) != 2 || reqs[0].Query.Has("offset") || reqs[1].Query.Get("offset") != nextCursor {
				t.Errorf("requests = %+v, want a first page and then one with --offset %s", reqs, nextCursor)
			}
			if tt.wantErrOut == "" && errOut != "" {
				t.Errorf("stderr = %q, want empty", errOut)
			}
			if !strings.Contains(errOut, tt.wantErrOut) {
				t.Errorf("stderr = %q, want %q", errOut, tt.wantErrOut)
			}
		})
	}
}

func TestList_DefaultLimitIsThePageSize(t *testing.T) {
	t.Setenv("FALCON_PAGE_SIZE", "7")
	env, rec := newHostsEnv(t)

	if _, _, err := env.Run(NewHostsCmd(env.Factory), "list"); err != nil {
		t.Fatalf("list error = %v", err)
	}
	if got := rec.Requests(combinedPath)[0].Query.Get("limit"); got != "7" {
		t.Errorf("limit sent = %q, want 7 from FALCON_PAGE_SIZE", got)
	}
}

func TestList_InvalidPagingSkipsAPI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		args    []string
		wantErr string
	}{
		{[]string{"--limit", "0"}, "--limit must be a positive number"},
		{[]string{"--limit", "-5"}, "--limit must be a positive number"},
		{[]string{"--all", "--limit", "5"}, "--all and --limit can't be used together"},
		{[]string{"--offset", nextCursor}, "unknown flag: --offset"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			env, rec := newHostsEnv(t)

			_, _, err := env.Run(NewHostsCmd(env.Factory), append([]string{"list"}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("list error = %v, want %q", err, tt.wantErr)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}
