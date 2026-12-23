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
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

// pagedSessions serves total session IDs by offset and limit, with the
// total, and the records for any IDs. Like the API, it fails when
// offset+limit is past 10,000. It records the limit and offset of each query.
type pagedSessions struct {
	t     *testing.T
	total int
	// firstTotal, when set, is the total reported on the first page, as if
	// sessions were added during the walk.
	firstTotal int

	mu      sync.Mutex
	queries []string // "limit@offset"
	batches []int
}

func (f *pagedSessions) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method + " " + r.URL.Path {
	case http.MethodGet + " " + pathSessionsQuery:
		q := r.URL.Query()
		f.mu.Lock()
		f.queries = append(f.queries, q.Get("limit")+"@"+q.Get("offset"))
		f.mu.Unlock()
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		if offset+limit > 10000 {
			falcontest.WriteJSON(f.t, w, http.StatusBadRequest, map[string]any{
				"errors": []map[string]any{{"code": 500, "message": "could not list active sessions"}},
			})
			return
		}
		ids := []string{}
		for i := offset; i < min(offset+limit, f.total); i++ {
			ids = append(ids, fmt.Sprintf("s%d", i))
		}
		total := f.total
		if f.firstTotal > 0 && offset == 0 {
			total = f.firstTotal
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{
			"resources": ids,
			// Like the API, meta.pagination.offset is where the next page starts.
			"meta": map[string]any{"pagination": map[string]any{"offset": offset + len(ids), "limit": limit, "total": total}},
		})
	case http.MethodPost + " " + pathSessionsGet:
		var body struct {
			IDs []string `json:"ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.batches = append(f.batches, len(body.IDs))
		f.mu.Unlock()
		found := []map[string]any{}
		for _, id := range body.IDs {
			found = append(found, map[string]any{"id": id})
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{"resources": found})
	default:
		http.NotFound(w, r)
	}
}

func (f *pagedSessions) requests() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.queries, ",")
}

func runSessions(t *testing.T, api *pagedSessions, tty, agent bool, args ...string) (out, errOut string, err error) {
	t.Helper()
	env := cmdtest.NewEnv(t, api)
	env.Factory.IOStreams.SetStdoutTTY(tty)
	env.Factory.IOStreams.SetAgent(agent)
	return env.Run(NewRTRCmd(env.Factory), append([]string{"sessions", "list", "--output", "jsonl"}, args...)...)
}

func TestSessionsList_Paging(t *testing.T) {
	t.Parallel()
	const hint = "Showing 5 of about 250 sessions. Use --limit for more, or --all for every one.\n"
	tests := []struct {
		name     string
		total    int
		tty      bool
		agent    bool
		args     []string
		wantN    int
		wantReqs string // "" means not checked
		wantHint string // "" means stderr must be empty
	}{
		{name: "default is 30", total: 250, wantN: 30, wantReqs: "30@0"},
		{name: "limit above one page", total: 250, args: []string{"--limit", "150"}, wantN: 150, wantReqs: "100@0,50@100"},
		{name: "a limit above the old default is the number of sessions", total: 250, args: []string{"--limit", "5000"}, wantN: 250, wantReqs: "100@0,100@100,100@200"},
		{name: "all", total: 250, args: []string{"--all"}, wantN: 250, wantReqs: "100@0,100@100,100@200"},
		{name: "terminal hint", total: 250, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: hint},
		{name: "agent hint in a pipe", total: 250, agent: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: hint},
		{name: "plain pipe has no hint", total: 250, args: []string{"--limit", "5"}, wantN: 5},
		{name: "terminal, all has no hint", total: 40, tty: true, args: []string{"--all"}, wantN: 40},
		{name: "terminal, every match returned", total: 3, tty: true, args: []string{"--limit", "5"}, wantN: 3},
		{name: "terminal hint past the window offers no --all", total: 12000, tty: true, args: []string{"--limit", "5"}, wantN: 5,
			wantHint: "Showing 5 of about 12000 sessions. Use --limit (up to 10000) for more, or narrow the filter.\n"},
		{name: "--limit 10000 reads to the window", total: 12000, args: []string{"--limit", "10000"}, wantN: 10000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &pagedSessions{t: t, total: tt.total}
			out, errOut, err := runSessions(t, api, tt.tty, tt.agent, tt.args...)
			if err != nil {
				t.Fatalf("sessions list error = %v", err)
			}
			if n := strings.Count(out, "\n"); n != tt.wantN {
				t.Errorf("stdout has %d sessions, want %d", n, tt.wantN)
			}
			if tt.wantReqs != "" && api.requests() != tt.wantReqs {
				t.Errorf("queries (limit@offset) = %s, want %s", api.requests(), tt.wantReqs)
			}
			if errOut != tt.wantHint {
				t.Errorf("stderr = %q, want %q", errOut, tt.wantHint)
			}
		})
	}
}

// TestSessionsList_PastTheWindow checks that a walk that needs more than the
// 10,000-session window fails after the first page, prints nothing and
// never asks the API past the window.
func TestSessionsList_PastTheWindow(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"--all"}, {"--limit", "10001"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			api := &pagedSessions{t: t, total: 12000}
			out, _, err := runSessions(t, api, false, false, args...)
			if !errors.Is(err, cmdutil.ErrPastMaxResults) || !strings.Contains(err.Error(), "matches about 12000 sessions and can read only the first 10000") {
				t.Fatalf("error = %v, want the depth error", err)
			}
			if out != "" || api.requests() != "100@0" {
				t.Errorf("stdout = %q after queries %s, want nothing after one query", out, api.requests())
			}
		})
	}
}

// TestSessionsList_TotalGrowsPastTheWindow checks that a walk that gets to
// the window only later prints what it got, then fails with ErrIncomplete.
func TestSessionsList_TotalGrowsPastTheWindow(t *testing.T) {
	t.Parallel()
	api := &pagedSessions{t: t, total: 12000, firstTotal: 9000}
	out, _, err := runSessions(t, api, false, false, "--all")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "printed the first 10000 of about 12000 sessions") {
		t.Fatalf("error = %v, want ErrIncomplete", err)
	}
	if n := strings.Count(out, "\n"); n != 10000 {
		t.Errorf("stdout has %d sessions, want 10000", n)
	}
	if strings.Contains(api.requests(), "@10000") {
		t.Errorf("queries went past the window: %s", api.requests())
	}
}

func TestSessionsList_RecordsComeInBatchesOf100(t *testing.T) {
	t.Parallel()
	api := &pagedSessions{t: t, total: 250}
	if _, _, err := runSessions(t, api, false, false, "--all"); err != nil {
		t.Fatalf("sessions list error = %v", err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.batches) != 3 || api.batches[0]+api.batches[1]+api.batches[2] != 250 {
		t.Errorf("entities batches = %v, want three that add up to 250", api.batches)
	}
}

func TestSessionsList_DefaultLimitIsThePageSize(t *testing.T) {
	t.Setenv("FALCON_PAGE_SIZE", "7")
	api := &pagedSessions{t: t, total: 250}
	if _, _, err := runSessions(t, api, false, false); err != nil {
		t.Fatalf("sessions list error = %v", err)
	}
	if got := api.requests(); got != "7@0" {
		t.Errorf("queries = %s, want 7@0 from FALCON_PAGE_SIZE", got)
	}
}

func TestSessionsList_InvalidPagingSkipsAPI(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		args    []string
		wantErr string
	}{
		{[]string{"--all", "--limit", "5"}, "--all and --limit can't be used together"},
		{[]string{"--limit", "0"}, "--limit must be a positive number"},
		{[]string{"--offset", "100"}, "unknown flag: --offset"},
		{[]string{"--all", "--max-results", "100"}, "unknown flag: --max-results"},
		{[]string{"extra"}, "unknown command \"extra\""},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			api := &pagedSessions{t: t, total: 250}
			out, _, err := runSessions(t, api, false, false, tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if out != "" || api.requests() != "" {
				t.Errorf("stdout = %q after queries %q, want nothing", out, api.requests())
			}
		})
	}
}
