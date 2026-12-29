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

package users

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

// pagedUsers serves total user IDs by offset and limit, with the total, and
// the records for any IDs. It records the limit and offset of each query.
type pagedUsers struct {
	t     *testing.T
	total int

	mu      sync.Mutex
	queries []string // "limit@offset"
	batches []int    // IDs per retrieve request
}

func (f *pagedUsers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method + " " + r.URL.Path {
	case http.MethodGet + " " + queryUsersPath:
		q := r.URL.Query()
		f.mu.Lock()
		f.queries = append(f.queries, q.Get("limit")+"@"+q.Get("offset"))
		f.mu.Unlock()
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		ids := []string{}
		for i := offset; i < min(offset+limit, f.total); i++ {
			ids = append(ids, fmt.Sprintf("u%d", i))
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{
			"resources": ids,
			"meta":      map[string]any{"pagination": map[string]any{"offset": offset, "limit": limit, "total": f.total}},
		})
	case http.MethodPost + " " + retrieveUsersPath:
		var body struct {
			IDs []string `json:"ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.batches = append(f.batches, len(body.IDs))
		f.mu.Unlock()
		found := []map[string]any{}
		for _, id := range body.IDs {
			found = append(found, map[string]any{"uuid": id, "uid": id + "@example.com"})
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{"resources": found})
	default:
		http.NotFound(w, r)
	}
}

func (f *pagedUsers) requests() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.queries, ",")
}

func runPaged(t *testing.T, api *pagedUsers, tty, agent bool, args ...string) (out, errOut string, err error) {
	t.Helper()
	env := cmdtest.NewEnv(t, api)
	env.Factory.IOStreams.SetStdoutTTY(tty)
	env.Factory.IOStreams.SetAgent(agent)
	return env.Run(NewUsersCmd(env.Factory), append([]string{"list", "--output", "jsonl"}, args...)...)
}

func TestList_Paging(t *testing.T) {
	t.Parallel()
	const hint = "Showing 5 of about 1200 users. Use --limit for more, or --all for every one.\n"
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
		{name: "default is 30", total: 1200, wantN: 30, wantReqs: "30@0"},
		{name: "limit above one page", total: 1200, args: []string{"--limit", "700"}, wantN: 700, wantReqs: "500@0,200@500"},
		{name: "a limit above the old 500 cap is the number of users", total: 1200, args: []string{"--limit", "5000"}, wantN: 1200, wantReqs: "500@0,500@500,500@1000"},
		{name: "all", total: 1200, args: []string{"--all"}, wantN: 1200, wantReqs: "500@0,500@500,500@1000"},
		{name: "all stops at the total", total: 1000, args: []string{"--all"}, wantN: 1000, wantReqs: "500@0,500@500"},
		{name: "terminal hint", total: 1200, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: hint},
		{name: "agent hint in a pipe", total: 1200, agent: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: hint},
		{name: "plain pipe has no hint", total: 1200, args: []string{"--limit", "5"}, wantN: 5},
		{name: "terminal, all has no hint", total: 40, tty: true, args: []string{"--all"}, wantN: 40},
		{name: "agent, all has no hint", total: 40, agent: true, args: []string{"--all"}, wantN: 40},
		{name: "terminal, every match returned", total: 3, tty: true, args: []string{"--limit", "5"}, wantN: 3},
		{name: "no matches", total: 0, tty: true, wantN: 0, wantReqs: "30@0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &pagedUsers{t: t, total: tt.total}
			out, errOut, err := runPaged(t, api, tt.tty, tt.agent, tt.args...)
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			if n := strings.Count(out, "\n"); n != tt.wantN {
				t.Errorf("stdout has %d users, want %d", n, tt.wantN)
			}
			if strings.Contains(out, "Showing") {
				t.Errorf("stdout has the hint: %q", out)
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

func TestList_RecordsComeInBatchesOf100(t *testing.T) {
	t.Parallel()
	api := &pagedUsers{t: t, total: 250}
	if _, _, err := runPaged(t, api, false, false, "--all"); err != nil {
		t.Fatalf("list error = %v", err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	sum, largest := 0, 0
	for _, n := range api.batches {
		sum += n
		largest = max(largest, n)
	}
	if len(api.batches) != 3 || sum != 250 || largest != 100 {
		t.Errorf("retrieve batches = %v, want three of at most 100 IDs", api.batches)
	}
}

func TestList_DefaultLimitIsThePageSize(t *testing.T) {
	t.Setenv("FALCON_PAGE_SIZE", "7")
	api := &pagedUsers{t: t, total: 500}
	if _, _, err := runPaged(t, api, false, false); err != nil {
		t.Fatalf("list error = %v", err)
	}
	if got := api.requests(); got != "7@0" {
		t.Errorf("queries = %s, want 7@0 from FALCON_PAGE_SIZE", got)
	}
}

func TestList_InvalidPagingSkipsAPI(t *testing.T) {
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
			api := &pagedUsers{t: t, total: 500}
			out, _, err := runPaged(t, api, false, false, tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if out != "" || api.requests() != "" {
				t.Errorf("stdout = %q after queries %q, want nothing", out, api.requests())
			}
		})
	}
}

// TestList_AllPastTenThousand checks that --all reads every user past
// 10,000, as the endpoint has no depth window, and warns once on stderr.
func TestList_AllPastTenThousand(t *testing.T) {
	t.Parallel()
	api := &pagedUsers{t: t, total: 10200}
	out, errOut, err := runPaged(t, api, false, false, "--all")
	if err != nil {
		t.Fatalf("error = %v", err)
	}
	if n := strings.Count(out, "\n"); n != 10200 {
		t.Errorf("stdout has %d users, want 10200", n)
	}
	if errOut != "warning: fetching about 10200 users; press Ctrl-C to stop, or narrow the filter\n" {
		t.Errorf("stderr = %q, want one warning", errOut)
	}
}
