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

package hosts

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

func TestMissingIDs(t *testing.T) {
	t.Parallel()

	upper := "ABC123"
	lower := "def456"
	devices := []*models.DeviceapiDeviceSwagger{
		{DeviceID: &upper},
		{DeviceID: &lower},
		{DeviceID: nil},
		nil,
	}

	tests := []struct {
		name      string
		requested []string
		want      []string
	}{
		{"all found, case-insensitive", []string{"abc123", "DEF456"}, nil},
		{"reports missing in request order", []string{"zzz", "abc123", "yyy"}, []string{"zzz", "yyy"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := missingIDs(tt.requested, devices); !slices.Equal(got, tt.want) {
				t.Errorf("missingIDs(%q) = %q, want %q", tt.requested, got, tt.want)
			}
		})
	}
}

func TestGet(t *testing.T) {
	t.Parallel()
	env, rec := newHostsEnv(t)

	out, errOut, err := env.Run(NewHostsCmd(env.Factory), "get", webID, webID, " ", unknownID)
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 IDs did not match any host: "+unknownID) {
		t.Fatalf("get error = %v, want ErrIncomplete naming %s", err, unknownID)
	}
	if !strings.Contains(out, "web-01") {
		t.Errorf("stdout missing web-01:\n%s", out)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty: the error reports the missing IDs", errOut)
	}

	reqs := rec.Requests(detailsPath)
	if len(reqs) != 1 {
		t.Fatalf("details requests = %d, want 1", len(reqs))
	}
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.Unmarshal([]byte(reqs[0].Body), &body); err != nil {
		t.Fatalf("decode request body: %v", err)
	}
	if want := []string{webID, unknownID}; !slices.Equal(body.IDs, want) {
		t.Errorf("ids sent = %q, want %q", body.IDs, want)
	}
}

// TestGet_UnknownIDs checks that IDs the API rejects (HTTP 400 for malformed,
// 404 for well-formed ones with no host) are reported as not found, with
// ErrIncomplete, and the found hosts are still printed.
func TestGet_UnknownIDs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		ids         []string
		wantHosts   int
		wantMissing string
	}{
		{name: "malformed and unknown alongside a found host", ids: []string{webID, "abc123", unknownID}, wantHosts: 1, wantMissing: "abc123, " + unknownID},
		{name: "only a malformed ID", ids: []string{"abc123"}, wantMissing: "abc123"},
		{name: "only an unknown well-formed ID", ids: []string{unknownID}, wantMissing: unknownID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, _ := newHostsEnv(t)

			out, _, err := env.Run(NewHostsCmd(env.Factory), append(append([]string{"get"}, tt.ids...), "--output", "json")...)
			if !errors.Is(err, cmdutil.ErrIncomplete) {
				t.Fatalf("get error = %v, want ErrIncomplete", err)
			}
			var devices []map[string]any
			if err := json.Unmarshal([]byte(out), &devices); err != nil {
				t.Fatalf("stdout is not a JSON array: %v\n%s", err, out)
			}
			if len(devices) != tt.wantHosts {
				t.Errorf("hosts = %d, want %d", len(devices), tt.wantHosts)
			}
			if !strings.HasSuffix(err.Error(), "match any host: "+tt.wantMissing) {
				t.Errorf("get error = %q, want it to name %s", err, tt.wantMissing)
			}
		})
	}
}

// TestGet_Stdin checks that "-" reads device IDs from stdin, one per line,
// and that "-" with other IDs is an error before any request.
func TestGet_Stdin(t *testing.T) {
	t.Parallel()
	env, rec := newHostsEnv(t)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(webID + "\n\n" + webID + "\n"))

	out, _, err := env.Run(NewHostsCmd(env.Factory), "get", "-", "--columns", "hostname", "--no-headers")
	if err != nil || out != "web-01\n" {
		t.Fatalf("get - = %q, %v; want web-01", out, err)
	}
	if n := len(rec.Requests(detailsPath)); n != 1 {
		t.Errorf("details requests = %d, want 1", n)
	}

	env, rec = newHostsEnv(t)
	if _, _, err := env.Run(NewHostsCmd(env.Factory), "get", webID, "-"); err == nil || !strings.Contains(err.Error(), `"-" reads device IDs from stdin`) {
		t.Fatalf("get <id> - error = %v, want a usage error", err)
	}
	if n := len(rec.Requests("")); n != 0 {
		t.Errorf("sent %d requests, want none", n)
	}
}

func TestGet_RequiresAnID(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"get"}, {"get", " ", ""}} {
		t.Run(strings.Join(args, ","), func(t *testing.T) {
			t.Parallel()
			env, rec := newHostsEnv(t)

			if _, _, err := env.Run(NewHostsCmd(env.Factory), args...); err == nil {
				t.Fatal("get succeeded without a device ID")
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}
