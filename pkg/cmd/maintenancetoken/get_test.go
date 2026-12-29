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

package maintenancetoken

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

func TestGetOptionsValidate(t *testing.T) {
	t.Parallel()

	const msg = "INC-1"
	tests := []struct {
		name    string
		opts    getOptions
		wantErr error
		wantSub string
	}{
		{name: "no target", opts: getOptions{AuditMessage: msg}, wantErr: ErrNoTarget},
		{name: "device ids and bulk", opts: getOptions{DeviceIDs: []string{"a"}, Bulk: true, AuditMessage: msg}, wantErr: ErrConflictingTargets},
		{name: "device ids and filter", opts: getOptions{DeviceIDs: []string{"a"}, Filter: "hostname:'x'", AuditMessage: msg}, wantErr: ErrConflictingTargets},
		{name: "bulk and filter", opts: getOptions{Bulk: true, Filter: "hostname:'x'", AuditMessage: msg}, wantErr: ErrConflictingTargets},
		{name: "missing audit message", opts: getOptions{Bulk: true}, wantErr: ErrNoAuditMessage},
		{name: "blank audit message", opts: getOptions{Bulk: true, AuditMessage: "   "}, wantErr: ErrNoAuditMessage},
		{name: "filter max-devices zero", opts: getOptions{Filter: "hostname:'x'", MaxDevices: 0, AuditMessage: msg}, wantSub: "--max-devices"},
		{name: "filter max-devices too large", opts: getOptions{Filter: "hostname:'x'", MaxDevices: maxQueryLimit + 1, AuditMessage: msg}, wantSub: "--max-devices"},
		{name: "bulk ok", opts: getOptions{Bulk: true, AuditMessage: msg}},
		{name: "filter ok", opts: getOptions{Filter: "hostname:'x'", MaxDevices: defaultMaxDevices, AuditMessage: msg}},
		{name: "max-devices ignored without filter", opts: getOptions{Bulk: true, MaxDevices: 0, AuditMessage: msg}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := tt.opts
			err := o.validate()

			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("got %v, want %v", err, tt.wantErr)
				}
			case tt.wantSub != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantSub) {
					t.Fatalf("got %v, want error containing %q", err, tt.wantSub)
				}
			default:
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
}

// TestGet_TargetArgs checks how the device ID arguments are read: from
// stdin with "-", trimmed and without duplicates, and never mixed with
// another target. Every case fails or succeeds before any reveal it
// doesn't need.
func TestGet_TargetArgs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		args        []string
		stdin       string
		wantErr     string
		wantReveals int
	}{
		{name: "stdin, with blanks and a duplicate", args: []string{"-"}, stdin: aid1 + "\n\n " + aid1 + " \n" + aid2 + "\n", wantReveals: 2},
		{name: "dash with an ID", args: []string{aid1, "-"}, wantErr: `"-" reads device IDs from stdin`},
		{name: "only blank IDs", args: []string{" "}, wantErr: "no device IDs given"},
		{name: "IDs and --bulk", args: []string{aid1, "--bulk"}, wantErr: ErrConflictingTargets.Error()},
		{name: "old --device-id flag", args: []string{"--device-id", aid1}, wantErr: "unknown flag: --device-id"},
		{name: "no audit message", args: []string{aid1, "--audit-message", ""}, wantErr: ErrNoAuditMessage.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newTokenEnv(t, nil, 0)
			env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(tt.stdin))

			args := append([]string{"get", "--audit-message", "CHG-1"}, tt.args...)
			_, _, err := env.Run(NewMaintenanceTokenCmd(env.Factory), args...)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if n := len(rec.Requests(revealPath)); n != tt.wantReveals {
				t.Errorf("reveal requests = %d, want %d", n, tt.wantReveals)
			}
		})
	}
}

// TestRunGetValidatesBeforeClient checks that bad flags fail before any client
// is built, so a typo never reaches the API.
func TestRunGetValidatesBeforeClient(t *testing.T) {
	t.Parallel()

	// A nil Factory panics if runGet tries to build a client.
	err := runGet(t.Context(), &getOptions{Bulk: true})
	if !errors.Is(err, ErrNoAuditMessage) {
		t.Fatalf("got %v, want %v", err, ErrNoAuditMessage)
	}
}

const (
	revealPath    = "/policy/combined/reveal-uninstall-token/v1"
	hostQueryPath = "/devices/queries/devices/v1"
	aid1          = "aid1aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	aid2          = "aid2bbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// tokenFor is the fake token the API reveals for a device.
func tokenFor(id string) string { return "tok-" + id[:4] }

// newTokenEnv serves reveal calls for known (aid1, aid2, the bulk ID) and
// returns 404 for any other device. The hosts query matches hostIDs and
// reports total matching hosts.
func newTokenEnv(t *testing.T, hostIDs []string, total int) (*cmdtest.Env, *cmdtest.Recorder) {
	t.Helper()
	known := []string{aid1, aid2, "MAINTENANCE"}
	rec := cmdtest.NewRecorder(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case http.MethodPost + " " + revealPath:
			var req struct {
				DeviceID string `json:"device_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if !slices.Contains(known, req.DeviceID) {
				falcontest.WriteJSON(t, w, http.StatusNotFound, map[string]any{
					"errors": []any{map[string]any{"code": 404, "message": "device not found"}}, "resources": []any{},
				})
				return
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []any{
				map[string]any{"device_id": req.DeviceID, "uninstall_token": tokenFor(req.DeviceID)},
			}})
		case http.MethodGet + " " + hostQueryPath:
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"meta":      map[string]any{"pagination": map[string]any{"total": total}},
				"resources": hostIDs,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	return cmdtest.NewEnv(t, rec), rec
}

// revealedIDs returns the device_id of every reveal request, in order.
func revealedIDs(t *testing.T, rec *cmdtest.Recorder) []string {
	t.Helper()
	var ids []string
	for _, r := range rec.Requests(revealPath) {
		var req struct {
			DeviceID     string `json:"device_id"`
			AuditMessage string `json:"audit_message"`
		}
		if err := json.Unmarshal([]byte(r.Body), &req); err != nil {
			t.Fatalf("decode reveal body: %v", err)
		}
		if req.AuditMessage != "CHG-1" {
			t.Errorf("audit_message = %q, want CHG-1", req.AuditMessage)
		}
		ids = append(ids, req.DeviceID)
	}
	return ids
}

func TestGet(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		args     []string
		wantOut  string   // exact stdout, when set
		wantRe   []string // regexps stdout must match
		wantJSON int      // number of JSON records, when > 0
		wantIDs  []string
	}{
		{
			name:    "single device prints only the token",
			args:    []string{aid1},
			wantOut: tokenFor(aid1) + "\n",
			wantIDs: []string{aid1},
		},
		{
			name:    "bulk uses the MAINTENANCE device id",
			args:    []string{"--bulk"},
			wantOut: tokenFor("MAINTENANCE") + "\n",
			wantIDs: []string{"MAINTENANCE"},
		},
		{
			name:    "several devices print a table and dedupe ids",
			args:    []string{aid1, aid2, aid1, "--no-truncate"},
			wantRe:  []string{`DEVICE_ID\s+TOKEN`, aid1 + `\s+` + tokenFor(aid1), aid2 + `\s+` + tokenFor(aid2)},
			wantIDs: []string{aid1, aid2},
		},
		{
			name:    "filter resolves hosts and reveals each",
			args:    []string{"--filter", "platform_name:'Windows'", "--no-truncate"},
			wantRe:  []string{`DEVICE_ID\s+TOKEN`, aid1 + `\s+` + tokenFor(aid1), aid2 + `\s+` + tokenFor(aid2)},
			wantIDs: []string{aid1, aid2},
		},
		{
			name:     "json is a list of records even for one device",
			args:     []string{aid1, "--output", "json"},
			wantJSON: 1,
			wantIDs:  []string{aid1},
		},
		{
			name:    "jsonl prints one line per device",
			args:    []string{aid1, aid2, "--output", "jsonl"},
			wantRe:  []string{`(?m)\A\{[^\n]*` + tokenFor(aid1) + `[^\n]*\}\n\{[^\n]*` + tokenFor(aid2) + `[^\n]*\}\n\z`},
			wantIDs: []string{aid1, aid2},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newTokenEnv(t, []string{aid1, aid2}, 2)

			args := append([]string{"get", "--audit-message", "CHG-1"}, tt.args...)
			out, _, err := env.Run(NewMaintenanceTokenCmd(env.Factory), args...)
			if err != nil {
				t.Fatalf("get error = %v", err)
			}
			if tt.wantOut != "" && out != tt.wantOut {
				t.Errorf("stdout = %q, want %q", out, tt.wantOut)
			}
			for _, re := range tt.wantRe {
				if !regexp.MustCompile(re).MatchString(out) {
					t.Errorf("stdout does not match %s:\n%s", re, out)
				}
			}
			if tt.wantJSON > 0 {
				var recs []map[string]any
				if err := json.Unmarshal([]byte(out), &recs); err != nil {
					t.Fatalf("stdout is not a JSON array: %v\n%s", err, out)
				}
				if len(recs) != tt.wantJSON || recs[0]["uninstall_token"] != tokenFor(aid1) {
					t.Errorf("records = %v", recs)
				}
			}
			if got := revealedIDs(t, rec); !slices.Equal(got, tt.wantIDs) {
				t.Errorf("revealed = %q, want %q", got, tt.wantIDs)
			}
		})
	}
}

func TestGet_FilterSentToHostQuery(t *testing.T) {
	t.Parallel()
	env, rec := newTokenEnv(t, []string{aid1}, 1)

	out, _, err := env.Run(NewMaintenanceTokenCmd(env.Factory), "get", "--audit-message", "CHG-1",
		"--filter", "platform_name:'Windows'", "--max-devices", "7", "--no-truncate")
	if err != nil {
		t.Fatalf("get error = %v", err)
	}
	q := rec.Requests(hostQueryPath)[0].Query
	if q.Get("filter") != "platform_name:'Windows'" || q.Get("limit") != "7" {
		t.Errorf("host query = %v, want the filter and limit=7", q)
	}
	// A filter can match any number of hosts, so even one match keeps the
	// DEVICE_ID column; otherwise a script can't tell whose token it got.
	if !regexp.MustCompile(`DEVICE_ID\s+TOKEN\n` + aid1 + `\s+` + tokenFor(aid1)).MatchString(out) {
		t.Errorf("stdout should be a DEVICE_ID/TOKEN table:\n%s", out)
	}
}

// TestGet_PrintsNothingOnFailure checks that a partial failure never leaves
// some tokens on stdout, where a script could mistake them for the full set.
func TestGet_PrintsNothingOnFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		args        []string
		hostIDs     []string
		total       int
		wantErr     string
		wantReveals int
	}{
		{
			name:        "a later device fails",
			args:        []string{aid1, "unknown-aid"},
			wantErr:     "unknown-aid",
			wantReveals: 2,
		},
		{
			name:    "filter matches more than --max-devices",
			args:    []string{"--filter", "platform_name:'Windows'", "--max-devices", "1"},
			hostIDs: []string{aid1},
			total:   2,
			wantErr: "matched 2 hosts",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newTokenEnv(t, tt.hostIDs, tt.total)

			args := append([]string{"get", "--audit-message", "CHG-1"}, tt.args...)
			out, _, err := env.Run(NewMaintenanceTokenCmd(env.Factory), args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("get error = %v, want it to contain %q", err, tt.wantErr)
			}
			if out != "" {
				t.Errorf("stdout = %q, want nothing", out)
			}
			if n := len(rec.Requests(revealPath)); n != tt.wantReveals {
				t.Errorf("reveal requests = %d, want %d", n, tt.wantReveals)
			}
		})
	}
}
