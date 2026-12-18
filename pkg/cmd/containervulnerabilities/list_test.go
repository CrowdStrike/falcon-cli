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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

// pagedVulns serves the combined vulnerabilities endpoint with total
// vulnerabilities, paged by the request's offset and limit.
func pagedVulns(t *testing.T, total int) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		page := []map[string]any{}
		for i := offset; i < min(offset+limit, total); i++ {
			page = append(page, map[string]any{"cve_id": fmt.Sprintf("CVE-%d", i)})
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": page,
			"meta":      map[string]any{"pagination": map[string]any{"total": total}},
		})
	})
}

func TestList_AllPastTheOffsetCap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		args     []string
		wantN    int
		wantFail bool
	}{
		{name: "fails after printing the first 10000", args: []string{"--all"}, wantN: 10000, wantFail: true},
		{name: "--max-results stops and succeeds", args: []string{"--all", "--max-results", "300"}, wantN: 300},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := cmdtest.NewEnv(t, pagedVulns(t, 14000))

			out, errOut, err := env.Run(NewCmdList(env.Factory), append(tt.args, "--output", "json")...)
			if tt.wantFail {
				if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "more vulnerabilities match") {
					t.Fatalf("list error = %v, want ErrIncomplete", err)
				}
			} else if err != nil {
				t.Fatalf("list error = %v, want nil", err)
			}
			var got []map[string]any
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatalf("stdout is not a JSON array: %v", err)
			}
			if len(got) != tt.wantN {
				t.Errorf("printed %d vulnerabilities, want %d", len(got), tt.wantN)
			}
			if errOut != "" {
				t.Errorf("stderr = %q, want empty", errOut)
			}
		})
	}
}
