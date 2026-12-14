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

package iom

import (
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
)

var iomAPI = cmdtest.Routes{
	http.MethodGet + " /cloud-security-evaluations/queries/ioms/v1": cmdtest.OK(map[string]any{"resources": []string{"iom-001"}}),
	http.MethodGet + " /cloud-security-evaluations/entities/ioms/v1": cmdtest.OK(map[string]any{"resources": []any{map[string]any{
		"id":         "iom-001",
		"evaluation": map[string]any{"severity": "high", "status": "open", "created": "2025-06-01T12:00:00Z", "rule": map[string]any{"id": "rule-abc"}},
		"resource":   map[string]any{"resource_id": "arn:aws:s3:::my-bucket"},
	}}}),
}

func TestList(t *testing.T) {
	t.Parallel()
	env := cmdtest.NewEnv(t, iomAPI.Handler(t))

	out, _, err := env.Run(NewIOMCmd(env.Factory), "list", "--output", "csv")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	want := "ID,RULE_ID,SEVERITY,RESOURCE_ID,STATUS,CREATED\n" +
		"iom-001,rule-abc,high,arn:aws:s3:::my-bucket,open,2025-06-01\n"
	if out != want {
		t.Errorf("stdout =\n%s\nwant\n%s", out, want)
	}
}

// TestList_LimitCap checks that --limit above the page maximum fails without a
// request, but is allowed as the page size with --all.
func TestList_LimitCap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		args    []string
		wantErr bool
	}{
		{args: []string{"--limit", "101"}, wantErr: true},
		{args: []string{"--limit", "101", "--all"}},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(iomAPI.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(NewIOMCmd(env.Factory), append([]string{"list"}, tt.args...)...)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "exceeds the maximum of 100") {
					t.Fatalf("list error = %v, want a limit error", err)
				}
				if n := len(rec.Requests("")); n != 0 {
					t.Errorf("sent %d requests, want none", n)
				}
				return
			}
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
		})
	}
}
