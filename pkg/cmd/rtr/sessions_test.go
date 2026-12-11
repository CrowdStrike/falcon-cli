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
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestSessionsList(t *testing.T) {
	t.Parallel()
	env, rec := newRTREnv(t,
		route{method: http.MethodGet, path: pathSessionsQuery, fixture: "sessions_query.json"},
		route{method: http.MethodPost, path: pathSessionsGet, fixture: "sessions_entities.json"},
	)

	out, _, err := env.Run(NewRTRCmd(env.Factory), "sessions", "list", "--filter", "deleted_at:null")
	if err != nil {
		t.Fatalf("sessions list error = %v", err)
	}
	for _, s := range []string{"sess-0001", "web-win-01", "2026-11-30"} {
		if !strings.Contains(out, s) {
			t.Errorf("stdout missing %q:\n%s", s, out)
		}
	}
	if got := strs(body(t, rec, pathSessionsGet)["ids"]); !slices.Equal(got, []string{"sess-0001"}) {
		t.Errorf("ids = %v", got)
	}
}
