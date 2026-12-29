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

package cloudcompliance

import (
	"fmt"
	"io"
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

// postureCmd is one of the two posture commands, with the paths of its API.
type postureCmd struct {
	name                    string
	noun                    string
	queryPath, posturesPath string
	new, get                func(*factory.Factory) *cobra.Command
}

var postureCmds = []postureCmd{
	{
		name: "frameworks", noun: "frameworks",
		queryPath:    "/cloud-policies/queries/compliance/frameworks/v1",
		posturesPath: "/cloud-security-compliance/entities/framework-posture-summaries/v1",
		new:          newCmdFrameworksList,
		get:          newCmdFrameworksGet,
	},
	{
		name: "rules", noun: "rules",
		queryPath:    "/cloud-policies/queries/rules/v1",
		posturesPath: "/cloud-security-compliance/entities/rule-posture-summaries/v1",
		new:          newCmdRulesList,
		get:          newCmdRulesGet,
	},
}

// postureAPI serves total IDs by offset and limit, with the total, and a
// summary for each ID it is given. It records the limit of each ID query
// and the number of posture requests.
type postureAPI struct {
	t     *testing.T
	pc    postureCmd
	total int

	mu       sync.Mutex
	limits   []string
	postures int
}

func (f *postureAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case f.pc.posturesPath:
		f.postures++
		res := []map[string]any{}
		for _, id := range q["ids"] {
			res = append(res, map[string]any{"id": id, "name": id})
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{"resources": res})
	case f.pc.queryPath:
		f.limits = append(f.limits, q.Get("limit"))
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		page := []string{}
		for i := offset; i < min(offset+limit, f.total); i++ {
			page = append(page, fmt.Sprintf("id%d", i))
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{
			"resources": page,
			"meta":      map[string]any{"pagination": map[string]any{"total": f.total}},
		})
	default:
		http.NotFound(w, r)
	}
}

func (f *postureAPI) requests() (limits []string, postures int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.limits...), f.postures
}

// runPosture runs the command with the streams marked as a terminal's when
// tty is set, and as an AI agent's when agent is set, as AI_AGENT does.
func runPosture(t *testing.T, api *postureAPI, tty, agent bool, args ...string) (out, errOut string, err error) {
	t.Helper()
	env := cmdtest.NewEnv(t, api)
	env.Factory.IOStreams.SetStdoutTTY(tty)
	env.Factory.IOStreams.SetAgent(agent)
	return env.Run(api.pc.new(env.Factory), append([]string{"--output", "jsonl"}, args...)...)
}

func TestPostures_Paging(t *testing.T) {
	t.Parallel()
	for _, pc := range postureCmds {
		hint := func(got, total int) string {
			return fmt.Sprintf("Showing %d of about %d %s. Use --limit for more, or --all for every one.", got, total, pc.noun)
		}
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
			{name: "default is 30", total: 87, wantN: 30, wantLimits: "30"},
			{name: "limit above one page", total: 2500, args: []string{"--limit", "1250"}, wantN: 1250, wantLimits: "500,500,250"},
			{name: "all", total: 1250, args: []string{"--all"}, wantN: 1250, wantLimits: "500,500,500"},
			{name: "terminal hint", total: 87, tty: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: hint(5, 87)},
			{name: "pipe has no hint", total: 87, args: []string{"--limit", "5"}, wantN: 5},
			{name: "agent hint", total: 87, agent: true, args: []string{"--limit", "5"}, wantN: 5, wantHint: hint(5, 87)},
			{name: "agent, all has no hint", total: 50, agent: true, args: []string{"--all"}, wantN: 50},
			{name: "terminal, every match returned", total: 3, tty: true, args: []string{"--limit", "5"}, wantN: 3},
		}
		for _, tt := range tests {
			t.Run(pc.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				api := &postureAPI{t: t, pc: pc, total: tt.total}
				out, errOut, err := runPosture(t, api, tt.tty, tt.agent, tt.args...)
				if err != nil {
					t.Fatalf("error = %v", err)
				}
				if n := strings.Count(out, "\n"); n != tt.wantN {
					t.Errorf("stdout has %d records, want %d", n, tt.wantN)
				}
				limits, _ := api.requests()
				if tt.wantLimits != "" && strings.Join(limits, ",") != tt.wantLimits {
					t.Errorf("request limits = %v, want %s", limits, tt.wantLimits)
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

func TestPostures_DefaultLimitIsThePageSize(t *testing.T) {
	t.Setenv("FALCON_PAGE_SIZE", "7")
	for _, pc := range postureCmds {
		api := &postureAPI{t: t, pc: pc, total: 87}
		if _, _, err := runPosture(t, api, false, false); err != nil {
			t.Fatalf("%s error = %v", pc.name, err)
		}
		if got, _ := api.requests(); len(got) != 1 || got[0] != "7" {
			t.Errorf("%s limits sent = %v, want [7] from FALCON_PAGE_SIZE", pc.name, got)
		}
	}
}

func TestPostures_InvalidFlagsSkipAPI(t *testing.T) {
	t.Parallel()
	for _, pc := range postureCmds {
		for _, tt := range []struct {
			args    []string
			wantErr string
		}{
			{[]string{"--all", "--limit", "5"}, "--all and --limit can't be used together"},
			{[]string{"--limit", "0"}, "--limit must be a positive number"},
			{[]string{"--offset", "100"}, "unknown flag: --offset"},
			{[]string{"--all", "--max-results", "100"}, "unknown flag: --max-results"},
			{[]string{"--ids", "a"}, "unknown flag: --ids"},
			{[]string{"extra"}, "unknown command \"extra\""},
		} {
			t.Run(pc.name+"/"+strings.Join(tt.args, " "), func(t *testing.T) {
				t.Parallel()
				api := &postureAPI{t: t, pc: pc, total: 87}
				out, _, err := runPosture(t, api, false, false, tt.args...)
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				if limits, postures := api.requests(); out != "" || len(limits) != 0 || postures != 0 {
					t.Errorf("stdout = %q after %d queries and %d posture requests, want nothing", out, len(limits), postures)
				}
			})
		}
	}
}

// TestPostures_AllPastTenThousand checks that --all reads every match past
// 10,000, as the ID queries have no depth window, and warns once on stderr.
func TestPostures_AllPastTenThousand(t *testing.T) {
	t.Parallel()
	pc := postureCmds[1]
	api := &postureAPI{t: t, pc: pc, total: 12192}
	out, errOut, err := runPosture(t, api, false, false, "--all")
	if err != nil {
		t.Fatalf("error = %v", err)
	}
	if n := strings.Count(out, "\n"); n != 12192 {
		t.Errorf("stdout has %d records, want 12192", n)
	}
	if want := "warning: fetching about 12192 rules; press Ctrl-C to stop, or narrow the filter\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
}

func TestFrameworkName(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, version, want string }{
		{"TSC 2017 rev 2020", "rev 2020", "TSC 2017 rev 2020"},
		{"PCI DSS v4.0", "v4.0", "PCI DSS v4.0"},
		{"custom", "1.0", "custom 1.0"},
		{"custom", "", "custom"},
	} {
		if got := frameworkName(tt.name, tt.version); got != tt.want {
			t.Errorf("frameworkName(%q, %q) = %q, want %q", tt.name, tt.version, got, tt.want)
		}
	}
}

// TestPostures_Get checks that get takes IDs as arguments or from stdin,
// sends them to the posture endpoint without the ID query, and fails after
// printing for an ID that matched nothing.
func TestPostures_Get(t *testing.T) {
	t.Parallel()
	for _, pc := range postureCmds {
		t.Run(pc.name, func(t *testing.T) {
			t.Parallel()
			api := &postureAPI{t: t, pc: pc}
			env := cmdtest.NewEnv(t, api)
			out, _, err := env.Run(pc.get(env.Factory), "a", "b", "--columns", "id", "--no-headers")
			if err != nil || out != "a\nb\n" {
				t.Errorf("get a b: stdout %q, error %v; want a and b", out, err)
			}
			if limits, postures := api.requests(); len(limits) != 0 || postures != 1 {
				t.Errorf("get a b: %d ID queries and %d posture requests, want 0 and 1", len(limits), postures)
			}

			env.Factory.IOStreams.In = io.NopCloser(strings.NewReader("c\n\nd\n"))
			if out, _, err := env.Run(pc.get(env.Factory), "-", "--columns", "id", "--no-headers"); err != nil || out != "c\nd\n" {
				t.Errorf("get -: stdout %q, error %v; want c and d", out, err)
			}
		})
	}
}
