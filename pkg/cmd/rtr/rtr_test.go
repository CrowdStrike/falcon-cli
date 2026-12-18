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
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
)

const (
	pathBatchInit     = "/real-time-response/combined/batch-init-session/v1"
	pathBatchCmd      = "/real-time-response/combined/batch-command/v1"
	pathBatchAR       = "/real-time-response/combined/batch-active-responder-command/v1"
	pathBatchAdmin    = "/real-time-response/combined/batch-admin-command/v1"
	pathHosts         = "/devices/combined/devices/v1"
	pathSessionsQuery = "/real-time-response/queries/sessions/v1"
	pathSessionsGet   = "/real-time-response/entities/sessions/GET/v1"
	pathScriptsQuery  = "/real-time-response/queries/scripts/v1"
	pathScriptsGet    = "/real-time-response/entities/scripts/v2"
	pathPutFilesQuery = "/real-time-response/queries/put-files/v1"
	pathPutFilesGet   = "/real-time-response/entities/put-files/v2"
	pathAudit         = "/real-time-response-audit/combined/sessions/v1"
)

// route answers method + path with a testdata fixture. When query is set, the
// decoded query string must also contain it. An empty fixture blocks until the
// client gives up, like a host that never answers.
type route struct {
	method  string
	path    string
	query   string
	fixture string
	status  int
}

// newRTREnv serves routes, first match wins; anything else gets HTTP 404.
func newRTREnv(t *testing.T, routes ...route) (*cmdtest.Env, *cmdtest.Recorder) {
	t.Helper()
	rec := cmdtest.NewRecorder(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoded, _ := url.QueryUnescape(r.URL.RawQuery)
		for _, rt := range routes {
			if r.Method != rt.method || r.URL.Path != rt.path || !strings.Contains(decoded, rt.query) {
				continue
			}
			if rt.fixture == "" {
				<-r.Context().Done()
				return
			}
			data, err := os.ReadFile(filepath.Join("testdata", rt.fixture))
			if err != nil {
				t.Errorf("fixture %s: %v", rt.fixture, err)
			}
			status := rt.status
			if status == 0 {
				status = http.StatusOK
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
			return
		}
		http.NotFound(w, r)
	}))
	return cmdtest.NewEnv(t, rec), rec
}

func paths(rec *cmdtest.Recorder) []string {
	var out []string
	for _, r := range rec.Requests("") {
		out = append(out, r.Path)
	}
	return out
}

// body decodes the JSON body of the first request to path.
func body(t *testing.T, rec *cmdtest.Recorder, path string) map[string]any {
	t.Helper()
	reqs := rec.Requests(path)
	if len(reqs) == 0 {
		t.Fatalf("no request to %s", path)
	}
	var b map[string]any
	if err := json.Unmarshal([]byte(reqs[0].Body), &b); err != nil {
		t.Fatalf("decode %s body: %v", path, err)
	}
	return b
}

// strs converts a decoded JSON array to strings.
func strs(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, _ := e.(string)
		out = append(out, s)
	}
	return out
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("error = %v, want it to contain %q", err, sub)
	}
}

// wantIncomplete fails the test unless err reports a run that completed on
// some hosts but not all, with a message that contains sub.
func wantIncomplete(t *testing.T, err error, sub string) {
	t.Helper()
	if !errors.Is(err, cmdutil.ErrIncomplete) {
		t.Fatalf("error = %v, want cmdutil.ErrIncomplete", err)
	}
	wantErr(t, err, sub)
}
