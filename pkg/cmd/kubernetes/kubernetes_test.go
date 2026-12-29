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

package kubernetes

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

// command is one list command of the group and the endpoint it calls.
type command struct {
	name    string
	path    string
	idField string
	maxPage int
	// noTotal is set for detections: its API reports the page size as the
	// total, so the command knows no total.
	noTotal bool
}

var commands = []command{
	{name: "clusters", path: "/container-security/combined/clusters/v1", idField: "cluster_id", maxPage: 200},
	{name: "containers", path: "/container-security/combined/containers/v1", idField: "container_id", maxPage: 200},
	{name: "images", path: "/container-security/combined/images/detail/v1", idField: "digest", maxPage: 100},
	{name: "detections", path: "/container-security/combined/detections/v1", idField: "detection_id", maxPage: 100, noTotal: true},
}

// fakeAPI serves total results for one command by offset and limit, and
// records the limit of each request.
type fakeAPI struct {
	t     *testing.T
	cmd   command
	total int

	mu     sync.Mutex
	limits []string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != f.cmd.path {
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
		page = append(page, map[string]any{f.cmd.idField: fmt.Sprintf("r-%d", i)})
	}
	total := f.total
	if f.cmd.noTotal {
		total = len(page)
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

// allLimits is the limits of an --all walk of maxPage+5 results: two full
// pages, the second of which comes back short and ends the walk, with or
// without a total.
func allLimits(c command) []string {
	page := strconv.Itoa(c.maxPage)
	return []string{page, page}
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
	return env.Run(NewKubernetesCmd(env.Factory), append([]string{api.cmd.name, "list", "--output", "jsonl"}, args...)...)
}

func TestList(t *testing.T) {
	t.Parallel()
	for _, c := range commands {
		page := strconv.Itoa(c.maxPage)
		tests := []struct {
			name       string
			total      int
			tty        bool
			agent      bool
			args       []string
			wantN      int
			wantLimits []string // nil: not checked
			wantHint   string   // "" means stderr must be empty
		}{
			{name: "default is 30", total: 500, args: nil, wantN: 30, wantLimits: []string{"30"}},
			{name: "limit above one page", total: 5000, args: []string{"--limit", strconv.Itoa(c.maxPage + 20)}, wantN: c.maxPage + 20, wantLimits: []string{page, "20"}},
			{name: "all", total: c.maxPage + 5, args: []string{"--all"}, wantN: c.maxPage + 5, wantLimits: allLimits(c)},
			{name: "terminal hint", total: 500, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: "Showing 5 of about 500 " + c.name + ". Use --limit for more, or --all for every one."},
			{name: "terminal hint past the window offers no --all", total: 20000, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: "Showing 5 of about 20000 " + c.name + ". Use --limit (up to 10000) for more, or narrow the filter."},
			{name: "pipe has no hint", total: 500, args: []string{"--limit", "5"}, wantN: 5},
			{name: "agent hint", total: 500, agent: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: "Showing 5 of about 500 " + c.name + ". Use --limit for more, or --all for every one."},
			{name: "agent, all has no hint", total: 50, agent: true, args: []string{"--all"}, wantN: 50},
			{name: "terminal, every match returned", total: 3, tty: true, args: []string{"--limit", "5"}, wantN: 3},
			{name: "terminal, all has no hint", total: 50, tty: true, args: []string{"--all"}, wantN: 50},
		}
		for _, tt := range tests {
			t.Run(c.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				if c.noTotal && tt.wantHint != "" {
					// No total, so no hint: the command can't say how many match.
					tt.wantHint = ""
				}
				api := &fakeAPI{t: t, cmd: c, total: tt.total}
				out, errOut, err := runAs(t, api, tt.tty, tt.agent, tt.args...)
				if err != nil {
					t.Fatalf("%s error = %v", c.name, err)
				}
				if n := strings.Count(out, "\n"); n != tt.wantN {
					t.Errorf("stdout has %d records, want %d", n, tt.wantN)
				}
				if strings.Contains(out, "Showing") {
					t.Errorf("stdout has the hint: %q", out)
				}
				if tt.wantLimits != nil && strings.Join(api.requests(), ",") != strings.Join(tt.wantLimits, ",") {
					t.Errorf("request limits = %v, want %v", api.requests(), tt.wantLimits)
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
}

func TestList_DefaultLimitIsThePageSize(t *testing.T) {
	t.Setenv("FALCON_PAGE_SIZE", "7")
	for _, c := range commands {
		api := &fakeAPI{t: t, cmd: c, total: 500}
		if _, _, err := run(t, api, false); err != nil {
			t.Fatalf("%s error = %v", c.name, err)
		}
		if got := api.requests(); len(got) != 1 || got[0] != "7" {
			t.Errorf("%s: limits sent = %v, want [7] from FALCON_PAGE_SIZE", c.name, got)
		}
	}
}

func TestList_InvalidPagingSkipsAPI(t *testing.T) {
	t.Parallel()
	for _, c := range commands {
		for _, tt := range []struct {
			args    []string
			wantErr string
		}{
			{[]string{"--all", "--limit", "5"}, "--all and --limit can't be used together"},
			{[]string{"--limit", "0"}, "--limit must be a positive number"},
			{[]string{"--offset", "100"}, "unknown flag: --offset"},
			{[]string{"--all", "--max-results", "100"}, "unknown flag: --max-results"},
		} {
			t.Run(c.name+"/"+strings.Join(tt.args, " "), func(t *testing.T) {
				t.Parallel()
				api := &fakeAPI{t: t, cmd: c, total: 500}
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
}

// TestList_PastTheWindow checks the 10000 window. With a total, --all and a
// --limit above the window fail after the first request with exit status 1
// and nothing on stdout. Detections has no total: it prints the first 10000
// and then fails as incomplete. A --limit at the window succeeds.
func TestList_PastTheWindow(t *testing.T) {
	t.Parallel()
	for _, c := range commands {
		for _, args := range [][]string{{"--all"}, {"--limit", "10001"}} {
			t.Run(c.name+"/"+strings.Join(args, " "), func(t *testing.T) {
				t.Parallel()
				api := &fakeAPI{t: t, cmd: c, total: 20000}
				out, errOut, err := run(t, api, true, args...)
				if c.noTotal {
					if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "printed the first 10000 detections; this API can read no more, so more may match") {
						t.Fatalf("error = %v, want ErrIncomplete after 10000", err)
					}
					if n := strings.Count(out, "\n"); n != 10000 {
						t.Errorf("stdout has %d records, want 10000", n)
					}
					return
				}
				flag := strings.Join(args, " ")
				want := fmt.Sprintf("this API matches about 20000 %s and can read only the first 10000, so %s can't return them. Narrow the filter, or set --limit to 10000 or less", c.name, flag)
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
		t.Run(c.name+"/limit at the window", func(t *testing.T) {
			t.Parallel()
			api := &fakeAPI{t: t, cmd: c, total: 20000}
			out, _, err := run(t, api, false, "--limit", "10000")
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if n := strings.Count(out, "\n"); n != 10000 {
				t.Errorf("stdout has %d records, want 10000", n)
			}
		})
	}
}

// TestDetections_ExactlyTheWindow pins what happens when exactly 10000
// detections match. The API reports no total and the last page is full, so
// the walk can't tell that none are left: it prints all 10000 and fails, and
// the error says that more may match.
func TestDetections_ExactlyTheWindow(t *testing.T) {
	t.Parallel()
	api := &fakeAPI{t: t, cmd: commands[3], total: 10000}
	out, _, err := run(t, api, false, "--all")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "so more may match") {
		t.Fatalf("error = %v, want ErrIncomplete that says more may match", err)
	}
	if n := strings.Count(out, "\n"); n != 10000 {
		t.Errorf("stdout has %d records, want 10000", n)
	}
	if n := len(api.requests()); n != 100 {
		t.Errorf("requests = %d, want 100: never past the window", n)
	}
}

func TestDetections_Sort(t *testing.T) {
	t.Parallel()
	var sort string
	env := cmdtest.NewEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sort = r.URL.Query().Get("sort")
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []any{}})
	}))
	if _, _, err := env.Run(NewKubernetesCmd(env.Factory), "detections", "list", "--sort", "last_detected.desc"); err != nil {
		t.Fatalf("detections error = %v", err)
	}
	if sort != "last_detected.desc" {
		t.Errorf("sort = %q, want last_detected.desc", sort)
	}
}
