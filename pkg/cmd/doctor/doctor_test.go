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

package doctor

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

// newDoctorEnv answers the clusters probe with 404, the images probe with an
// unexpected status and every other probe with 200.
func newDoctorEnv(t *testing.T) *cmdtest.Env {
	t.Helper()
	env := cmdtest.NewEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/container-security/combined/clusters"):
			falcontest.WriteJSON(t, w, http.StatusNotFound, map[string]any{"errors": []any{}})
		case strings.HasPrefix(r.URL.Path, "/container-security/combined/images"):
			w.WriteHeader(http.StatusTeapot)
		default:
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []any{}})
		}
	}))
	env.Config.ClientID = "abcdef0123456789"
	return env
}

func TestDoctor_JSON(t *testing.T) {
	t.Parallel()
	env := newDoctorEnv(t)

	out, _, err := env.Run(NewCmdDoctor(env.Factory), "--output", "json")
	if err != nil {
		t.Fatalf("doctor error = %v", err)
	}
	var results []probeResult
	if err := json.Unmarshal([]byte(out), &results); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	if len(results) != len(probeLabels) {
		t.Fatalf("got %d results, want one per probe (%d)", len(results), len(probeLabels))
	}
	if strings.Contains(out, "abcdef01") {
		t.Error("JSON output includes the client ID prefix")
	}

	want := map[string]struct {
		status probeStatus
		detail string
	}{
		"kubernetes clusters / containers": {probeNotFound, "HTTP 404"},
		"kubernetes images":                {probeError, "unexpected error"},
	}
	for _, r := range results {
		if r.Command == "" || r.Scope == "" {
			t.Errorf("result %+v has no command or scope label", r)
		}
		w, ok := want[r.Command]
		if !ok {
			w.status = probeOK
		}
		if r.Status != w.status || !strings.Contains(r.Detail, w.detail) {
			t.Errorf("%s = %s %q, want %s %q", r.Command, r.Status, r.Detail, w.status, w.detail)
		}
	}
}

func TestDoctor_Table(t *testing.T) {
	t.Parallel()
	env := newDoctorEnv(t)

	out, _, err := env.Run(NewCmdDoctor(env.Factory))
	if err != nil {
		t.Fatalf("doctor error = %v", err)
	}
	for _, s := range []string{
		"client: abcdef01...",
		"COMMAND",
		"Results: ✅ 5 available  ❌ 0 access denied  ⚠️  2 not provisioned",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("stdout missing %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "abcdef0123") {
		t.Error("table output shows more than the client ID prefix")
	}
}
