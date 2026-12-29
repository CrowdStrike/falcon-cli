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

package containervulnerabilities

import (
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

// fakeAPI serves total vulnerabilities by offset and limit, with the total,
// and records the limit of each request.
type fakeAPI struct {
	t     *testing.T
	total int
	// firstTotal, when set, is the total reported on the first page, as if
	// matches were added during the walk. The fake serves total results.
	firstTotal int

	mu     sync.Mutex
	limits []string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/container-security/combined/vulnerabilities/v1" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	f.mu.Lock()
	f.limits = append(f.limits, q.Get("limit"))
	f.mu.Unlock()
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	page := []map[string]any{}
	for i := offset; i < min(offset+limit, f.total); i++ {
		page = append(page, map[string]any{"cve_id": fmt.Sprintf("CVE-%d", i)})
	}
	total := f.total
	if f.firstTotal > 0 && offset == 0 {
		total = f.firstTotal
	}
	falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{
		"resources": page,
		"meta":      map[string]any{"pagination": map[string]any{"total": total}},
	})
}

func (f *fakeAPI) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.limits...)
}

func run(t *testing.T, api *fakeAPI, tty bool, args ...string) (out, errOut string, err error) {
	t.Helper()
	return runAs(t, api, tty, false, args...)
}

// runAs is run with the streams also marked as an AI agent's when agent is
// set, as AI_AGENT does.
func runAs(t *testing.T, api *fakeAPI, tty, agent bool, args ...string) (out, errOut string, err error) {
	t.Helper()
	env := cmdtest.NewEnv(t, api)
	env.Factory.IOStreams.SetStdoutTTY(tty)
	env.Factory.IOStreams.SetAgent(agent)
	return env.Run(NewCmdList(env.Factory), append([]string{"--output", "jsonl"}, args...)...)
}

func TestList(t *testing.T) {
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
		{name: "limit above one page", total: 5000, args: []string{"--limit", "250"}, wantN: 250, wantLimits: "100,100,50"},
		{name: "all", total: 230, args: []string{"--all"}, wantN: 230, wantLimits: "100,100,100"},
		{name: "terminal hint", total: 500, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: "Showing 5 of about 500 vulnerabilities. Use --limit for more, or --all for every one."},
		{name: "terminal hint past the window offers no --all", total: 22724, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: "Showing 5 of about 22724 vulnerabilities. Use --limit (up to 10000) for more, or narrow the filter."},
		{name: "pipe has no hint", total: 22724, args: []string{"--limit", "5"}, wantN: 5},
		{name: "agent hint", total: 500, agent: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: "Showing 5 of about 500 vulnerabilities. Use --limit for more, or --all for every one."},
		{name: "agent, all has no hint", total: 50, agent: true, args: []string{"--all"}, wantN: 50},
		{name: "terminal, every match returned", total: 3, tty: true, args: []string{"--limit", "5"}, wantN: 3},
		{name: "terminal, all has no hint", total: 50, tty: true, args: []string{"--all"}, wantN: 50},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &fakeAPI{t: t, total: tt.total}
			out, errOut, err := runAs(t, api, tt.tty, tt.agent, tt.args...)
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			if n := strings.Count(out, "\n"); n != tt.wantN {
				t.Errorf("stdout has %d records, want %d", n, tt.wantN)
			}
			if strings.Contains(out, "Showing") {
				t.Errorf("stdout has the hint: %q", out)
			}
			if tt.wantLimits != "" && strings.Join(api.requests(), ",") != tt.wantLimits {
				t.Errorf("request limits = %v, want %s", api.requests(), tt.wantLimits)
			}
			if tt.wantHint == "" && errOut != "" {
				t.Errorf("stderr = %q, want empty", errOut)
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
	if _, _, err := run(t, api, false); err != nil {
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
		{[]string{"--limit", "-1"}, "--limit must be a positive number"},
		{[]string{"--offset", "100"}, "unknown flag: --offset"},
		{[]string{"--all", "--max-results", "100"}, "unknown flag: --max-results"},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			api := &fakeAPI{t: t, total: 500}
			out, _, err := run(t, api, false, tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if out != "" || len(api.requests()) != 0 {
				t.Errorf("stdout = %q after %d requests, want nothing", out, len(api.requests()))
			}
		})
	}
}

// TestList_PastTheWindowFailsFast checks that --all and a --limit above the
// 10000 window fail after the first request, with nothing on stdout, and
// that a --limit at the window succeeds.
func TestList_PastTheWindowFailsFast(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"--all"}, {"--limit", "10001"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			api := &fakeAPI{t: t, total: 22724}
			out, errOut, err := run(t, api, true, args...)
			want := "this API matches about 22724 vulnerabilities and can read only the first 10000, so " + strings.Join(args, " ") +
				" can't return them. Narrow the filter, or set --limit to 10000 or less"
			if !errors.Is(err, cmdutil.ErrPastMaxResults) || errors.Is(err, cmdutil.ErrIncomplete) || err.Error() != want {
				t.Fatalf("error = %v, want ErrPastMaxResults: %q", err, want)
			}
			if out != "" || errOut != "" {
				t.Errorf("stdout = %q, stderr = %q; want both empty", out, errOut)
			}
			if n := len(api.requests()); n != 1 {
				t.Errorf("requests = %d, want only the first page", n)
			}
		})
	}
	t.Run("limit at the window", func(t *testing.T) {
		t.Parallel()
		api := &fakeAPI{t: t, total: 22724}
		out, _, err := run(t, api, false, "--limit", "10000")
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		if n := strings.Count(out, "\n"); n != 10000 {
			t.Errorf("stdout has %d records, want 10000", n)
		}
	})
}

// TestList_TotalGrowsPastTheWindow checks a walk that passed the check on the
// first page, then got to the window because more matches came in: it
// prints the 10000 it got, then fails as incomplete.
func TestList_TotalGrowsPastTheWindow(t *testing.T) {
	t.Parallel()
	// The first page reports 9990 matches; later pages report 10500.
	api := &fakeAPI{t: t, total: 10500, firstTotal: 9990}
	out, _, err := run(t, api, false, "--all")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "printed the first 10000 of about 10500 vulnerabilities") {
		t.Fatalf("error = %v, want ErrIncomplete with the grown total", err)
	}
	if n := strings.Count(out, "\n"); n != 10000 {
		t.Errorf("stdout has %d records, want 10000", n)
	}
}
