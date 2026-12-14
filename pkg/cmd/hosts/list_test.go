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
		args       []string
		wantOut    []string
		notOut     []string
		wantErrOut []string
	}{
		{
			name:       "table on stdout, next page hint on stderr",
			args:       []string{"--limit", "2"},
			wantOut:    []string{"DEVICE_ID", "web-01", "WIN-07", "contained"},
			notOut:     []string{nextCursor},
			wantErrOut: []string{"Fetched 2 of 5 matching hosts", "--offset " + nextCursor},
		},
		{
			name:       "csv keeps the token off stdout",
			args:       []string{"--output", "csv", "--columns", "hostname,status"},
			wantOut:    []string{"HOSTNAME,STATUS\n", "WIN-07,contained\n"},
			notOut:     []string{nextCursor},
			wantErrOut: []string{nextCursor},
		},
		{
			name:    "client-side grep",
			args:    []string{"--grep", "contained", "--columns", "hostname"},
			wantOut: []string{"WIN-07"},
			notOut:  []string{"web-01"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, _ := newHostsEnv(t)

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

	out, _, err := env.Run(NewHostsCmd(env.Factory), "list", "--output", "json")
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

func TestList_LastPagePrintsNoHint(t *testing.T) {
	t.Parallel()
	env, rec := newHostsEnv(t)

	_, errOut, err := env.Run(NewHostsCmd(env.Factory), "list", "--offset", nextCursor)
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty on the last page", errOut)
	}
	if got := rec.Requests(combinedPath)[0].Query.Get("offset"); got != nextCursor {
		t.Errorf("offset sent = %q, want %q", got, nextCursor)
	}
}

func TestList_InvalidLimitSkipsAPI(t *testing.T) {
	t.Parallel()

	for _, limit := range []string{"0", "10001"} {
		t.Run(limit, func(t *testing.T) {
			t.Parallel()
			env, rec := newHostsEnv(t)

			_, _, err := env.Run(NewHostsCmd(env.Factory), "list", "--limit", limit)
			if err == nil || !strings.Contains(err.Error(), "between 1 and 10000") {
				t.Fatalf("list error = %v, want a range error", err)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}
