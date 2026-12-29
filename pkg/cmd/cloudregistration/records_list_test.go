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
package cloudregistration

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/spf13/cobra"
)

// listCommand is one of the list commands whose endpoint returns records by
// offset and limit: azure, gcp and oci.
type listCommand struct {
	name    string
	path    string
	idField string
	page    int
	noun    string
	newCmd  func(f *factory.Factory) *cobra.Command
}

var listCommands = []listCommand{
	{name: "azure", path: "/cloud-connect-cspm-azure/entities/account/v1", idField: "tenant_id", page: 500, noun: "tenants", newCmd: newCmdAzureList},
	{name: "gcp", path: "/cloud-connect-cspm-gcp/entities/account/v1", idField: "parent_id", page: 500, noun: "accounts", newCmd: newCmdGCPList},
	{name: "oci", path: "/cloud-security-registration-oci/combined/accounts/v1", idField: "registration_id", page: 1000, noun: "tenancies", newCmd: newCmdOCIList},
}

// recordsAPI serves total records by offset and limit, with the total, and
// records the limit of each request.
type recordsAPI struct {
	t     *testing.T
	cmd   listCommand
	total int

	mu     sync.Mutex
	limits []string
}

func (f *recordsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
		page = append(page, map[string]any{f.cmd.idField: fmt.Sprintf("r%d", i)})
	}
	falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{
		"resources": page,
		"meta":      map[string]any{"pagination": map[string]any{"total": f.total}},
	})
}

func (f *recordsAPI) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.limits...)
}

// runList runs the list command with the streams marked as a terminal's when
// tty is set, and as an AI agent's when agent is set, as AI_AGENT does.
func runList(t *testing.T, api *recordsAPI, tty, agent bool, args ...string) (out, errOut string, err error) {
	t.Helper()
	env := cmdtest.NewEnv(t, api)
	env.Factory.IOStreams.SetStdoutTTY(tty)
	env.Factory.IOStreams.SetAgent(agent)
	return env.Run(api.cmd.newCmd(env.Factory), append([]string{"--output", "jsonl"}, args...)...)
}

func TestRecordsList_Paging(t *testing.T) {
	t.Parallel()
	for _, lc := range listCommands {
		p := lc.page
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
			{name: "default is 30", total: p, wantN: 30, wantLimits: "30"},
			{name: "limit above one page", total: 3 * p, args: []string{"--limit", strconv.Itoa(2*p + 7)}, wantN: 2*p + 7, wantLimits: fmt.Sprintf("%d,%d,7", p, p)},
			{name: "all", total: 2*p + 5, args: []string{"--all"}, wantN: 2*p + 5, wantLimits: fmt.Sprintf("%d,%d,%d", p, p, p)},
			{name: "terminal hint", total: 500, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: fmt.Sprintf("Showing 5 of about 500 %s. Use --limit for more, or --all for every one.", lc.noun)},
			{name: "pipe has no hint", total: 500, args: []string{"--limit", "5"}, wantN: 5},
			{name: "agent hint", total: 500, agent: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: fmt.Sprintf("Showing 5 of about 500 %s. Use --limit for more, or --all for every one.", lc.noun)},
			{name: "agent, all has no hint", total: 50, agent: true, args: []string{"--all"}, wantN: 50},
			{name: "terminal, every match returned", total: 3, tty: true, args: []string{"--limit", "5"}, wantN: 3},
		}
		for _, tt := range tests {
			t.Run(lc.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				api := &recordsAPI{t: t, cmd: lc, total: tt.total}
				out, errOut, err := runList(t, api, tt.tty, tt.agent, tt.args...)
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
}

func TestRecordsList_DefaultLimitIsThePageSize(t *testing.T) {
	t.Setenv("FALCON_PAGE_SIZE", "7")
	for _, lc := range listCommands {
		api := &recordsAPI{t: t, cmd: lc, total: 500}
		if _, _, err := runList(t, api, false, false); err != nil {
			t.Fatalf("%s list error = %v", lc.name, err)
		}
		if got := api.requests(); len(got) != 1 || got[0] != "7" {
			t.Errorf("%s: limits sent = %v, want [7] from FALCON_PAGE_SIZE", lc.name, got)
		}
	}
}

func TestRecordsList_InvalidPagingSkipsAPI(t *testing.T) {
	t.Parallel()
	for _, lc := range listCommands {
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
			t.Run(lc.name+"/"+strings.Join(tt.args, " "), func(t *testing.T) {
				t.Parallel()
				api := &recordsAPI{t: t, cmd: lc, total: 500}
				out, _, err := runList(t, api, false, false, tt.args...)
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

// TestRecordsList_AllPastTenThousand checks that --all reads every record past
// 10,000, as the endpoints have no depth window, and warns once on stderr.
func TestRecordsList_AllPastTenThousand(t *testing.T) {
	t.Parallel()
	for _, lc := range listCommands {
		t.Run(lc.name, func(t *testing.T) {
			t.Parallel()
			api := &recordsAPI{t: t, cmd: lc, total: 12192}
			out, errOut, err := runList(t, api, false, false, "--all")
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if n := strings.Count(out, "\n"); n != 12192 {
				t.Errorf("stdout has %d records, want 12192", n)
			}
			if want := fmt.Sprintf("warning: fetching about 12192 %s; press Ctrl-C to stop, or narrow the filter\n", lc.noun); errOut != want {
				t.Errorf("stderr = %q, want %q", errOut, want)
			}
		})
	}
}

// TestRecordsList_EmptyIsAnEmptyList checks that no registration prints [] as
// JSON, not null.
func TestRecordsList_EmptyIsAnEmptyList(t *testing.T) {
	t.Parallel()
	for _, lc := range listCommands {
		t.Run(lc.name, func(t *testing.T) {
			t.Parallel()
			env := cmdtest.NewEnv(t, &recordsAPI{t: t, cmd: lc})
			out, _, err := env.Run(lc.newCmd(env.Factory), "--output", "json")
			if err != nil || strings.TrimSpace(out) != "[]" {
				t.Errorf("stdout = %q, error %v; want [] and no error", out, err)
			}
		})
	}
}

// TestRecordsList_TableFlags checks that --grep and --sort-by work on the
// rows the CLI fetched, and --columns picks the ID column.
func TestRecordsList_TableFlags(t *testing.T) {
	t.Parallel()
	for _, lc := range listCommands {
		t.Run(lc.name, func(t *testing.T) {
			t.Parallel()
			api := &recordsAPI{t: t, cmd: lc, total: 12}
			env := cmdtest.NewEnv(t, api)
			col := lc.idField
			out, _, err := env.Run(lc.newCmd(env.Factory), "--grep", "r1", "--sort-by", col, "--columns", col, "--no-headers")
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			// r1, r10 and r11 match; sorted, r1 comes first.
			if want := "r1\nr10\nr11\n"; out != want {
				t.Errorf("stdout = %q, want %q", out, want)
			}
		})
	}
}
