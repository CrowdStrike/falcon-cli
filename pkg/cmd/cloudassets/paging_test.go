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

package cloudassets

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

// fakeAPI serves total IDs in pages linked by an after token, with the
// total, and records the limit of each query.
type fakeAPI struct {
	t     *testing.T
	total int

	mu     sync.Mutex
	limits []string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch r.URL.Path {
	case "/cloud-security-assets/queries/resources/v1":
		f.mu.Lock()
		f.limits = append(f.limits, q.Get("limit"))
		f.mu.Unlock()
		start, _ := strconv.Atoi(strings.TrimPrefix(q.Get("after"), "tok-"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		ids := []string{}
		for i := start; i < min(start+limit, f.total); i++ {
			ids = append(ids, fmt.Sprintf("id-%d", i))
		}
		next := ""
		if len(ids) > 0 {
			next = fmt.Sprintf("tok-%d", start+len(ids))
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{
			"resources": ids,
			"meta":      map[string]any{"next": next, "pagination": map[string]any{"total": f.total}},
		})
	case "/cloud-security-assets/entities/resources/v1":
		res := []map[string]any{}
		for _, id := range q["ids"] {
			res = append(res, map[string]any{"id": id})
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{"resources": res})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeAPI) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.limits...)
}

func runPaged(t *testing.T, api *fakeAPI, tty bool, args ...string) (out, errOut string, err error) {
	t.Helper()
	return runPagedAs(t, api, tty, false, args...)
}

// runPagedAs is runPaged with the streams also marked as an AI agent's when
// agent is set, as AI_AGENT does.
func runPagedAs(t *testing.T, api *fakeAPI, tty, agent bool, args ...string) (out, errOut string, err error) {
	t.Helper()
	env := cmdtest.NewEnv(t, api)
	env.Factory.IOStreams.SetStdoutTTY(tty)
	env.Factory.IOStreams.SetAgent(agent)
	return env.Run(NewAssetsCmd(env.Factory), append([]string{"list", "--output", "jsonl"}, args...)...)
}

func TestList_Paging(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		total      int
		tty        bool
		agent      bool
		args       []string
		wantN      int
		wantLimits string // "" means not checked
		wantHint   string // "" means stderr must be empty
	}{
		{name: "default is 30", total: 500, wantN: 30, wantLimits: "30"},
		{name: "limit above one page", total: 5000, args: []string{"--limit", "2500"}, wantN: 2500, wantLimits: "1000,1000,500"},
		{name: "limit above the matches", total: 40, args: []string{"--limit", "100"}, wantN: 40, wantLimits: "100,60"},
		{name: "all", total: 2300, args: []string{"--all"}, wantN: 2300, wantLimits: "1000,1000,1000,1000"},
		{name: "terminal hint", total: 500, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: "Showing 5 of about 500 assets. Use --limit for more, or --all for every one."},
		{name: "terminal hint past 10,000 still offers --all", total: 22724, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: "Showing 5 of about 22724 assets. Use --limit for more, or --all for every one."},
		{name: "pipe has no hint", total: 500, args: []string{"--limit", "5"}, wantN: 5},
		{name: "agent hint in a pipe", total: 500, agent: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: "Showing 5 of about 500 assets. Use --limit for more, or --all for every one."},
		{name: "agent, all has no hint", total: 50, agent: true, args: []string{"--all"}, wantN: 50},
		{name: "terminal, every match returned", total: 3, tty: true, args: []string{"--limit", "5"}, wantN: 3},
		{name: "terminal, all has no hint", total: 50, tty: true, args: []string{"--all"}, wantN: 50},
		{name: "large walk warns once and goes on", total: 12000, args: []string{"--all"}, wantN: 12000, wantHint: "warning: fetching about 12000 assets; press Ctrl-C to stop, or narrow the filter\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &fakeAPI{t: t, total: tt.total}
			out, errOut, err := runPagedAs(t, api, tt.tty, tt.agent, tt.args...)
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			if n := strings.Count(out, "\n"); n != tt.wantN {
				t.Errorf("stdout has %d records, want %d", n, tt.wantN)
			}
			if strings.Contains(out, "Showing") || strings.Contains(out, "warning") {
				t.Errorf("stdout has a note: %q", out)
			}
			if tt.wantLimits != "" && strings.Join(api.requests(), ",") != tt.wantLimits {
				t.Errorf("request limits = %v, want %s", api.requests(), tt.wantLimits)
			}
			if tt.wantHint == "" && errOut != "" {
				t.Errorf("stderr = %q, want empty", errOut)
			}
			if strings.HasPrefix(tt.wantHint, "warning") && strings.Count(errOut, "warning") != 1 {
				t.Errorf("stderr = %q, want one warning", errOut)
			}
			if !strings.Contains(errOut, tt.wantHint) {
				t.Errorf("stderr = %q, want %q", errOut, tt.wantHint)
			}
		})
	}
}

func TestList_DefaultLimitIsThePageSize(t *testing.T) {
	t.Setenv("FALCON_PAGE_SIZE", "7")
	api := &fakeAPI{t: t, total: 500}
	if _, _, err := runPaged(t, api, false); err != nil {
		t.Fatalf("list error = %v", err)
	}
	if got := api.requests(); len(got) != 1 || got[0] != "7" {
		t.Errorf("limits sent = %v, want [7] from FALCON_PAGE_SIZE", got)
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
		{[]string{"--after", "tok"}, "unknown flag: --after"},
		{[]string{"--all", "--max-results", "100"}, "unknown flag: --max-results"},
		{[]string{"extra"}, `unknown command "extra"`},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			api := &fakeAPI{t: t, total: 500}
			out, _, err := runPaged(t, api, false, tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if out != "" || len(api.requests()) != 0 {
				t.Errorf("stdout = %q after %d requests, want nothing", out, len(api.requests()))
			}
		})
	}
}
