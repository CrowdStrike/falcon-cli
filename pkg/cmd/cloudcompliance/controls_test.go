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
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
)

const (
	controlsPath = "/cloud-policies/entities/compliance/controls/v1"
	controlID    = "770e8400-e29b-41d4-a716-446655440002"
)

var control = map[string]any{"uuid": controlID, "code": "1.1", "name": "Encryption", "authority": "CIS", "origin": "CUSTOM"}

func TestControls_Commands(t *testing.T) {
	t.Parallel()
	api := cmdtest.Routes{
		http.MethodGet + " " + controlsPath:    cmdtest.OK(map[string]any{"resources": []any{control}}),
		http.MethodDelete + " " + controlsPath: cmdtest.OK(map[string]any{"resources": []string{controlID}}),
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "get", args: []string{"get", controlID, "--output", "csv", "--columns", "code,name", "--no-headers"}, want: "1.1,Encryption\n"},
		{name: "delete", args: []string{"delete", controlID, "-y", "-o", "csv"}, want: "RESULT,ERROR,ID\ndeleted,," + controlID + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := cmdtest.NewEnv(t, api.Handler(t))

			out, _, err := env.Run(NewCmdControls(env.Factory), tt.args...)
			if err != nil {
				t.Fatal(err)
			}
			if out != tt.want {
				t.Errorf("stdout = %q, want %q", out, tt.want)
			}
		})
	}
}

func TestControls_RequiredInputSkipsAPI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		args    []string
		wantErr string
	}{
		{[]string{"create"}, "required flag(s)"},
		{[]string{"create", "extra"}, "unknown command"},
		{[]string{"get"}, "requires at least 1 arg(s)"},
		{[]string{"delete"}, "requires at least 1 arg(s)"},
		{[]string{"get", "--ids", controlID}, "unknown flag: --ids"},
		{[]string{"delete", "--ids", controlID}, "unknown flag: --ids"},
		{[]string{"get", controlID, "-"}, `"-" reads compliance control IDs from stdin`},
		{[]string{"delete", controlID, "-"}, `"-" reads compliance control IDs from stdin`},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(NewCmdControls(env.Factory), tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

// TestControls_WritesNeedConfirmation checks that delete without --yes is
// refused before any request, and that --dry-run prints the plan and sends
// nothing.
func TestControls_WritesNeedConfirmation(t *testing.T) {
	t.Parallel()
	args := []string{"delete", controlID}

	t.Run("without --yes", func(t *testing.T) {
		t.Parallel()
		rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
		env := cmdtest.NewEnv(t, rec)

		_, _, err := env.Run(NewCmdControls(env.Factory), args...)
		if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
			t.Fatalf("error = %v, want a refusal that names --yes", err)
		}
		if n := len(rec.Requests("")); n != 0 {
			t.Errorf("sent %d requests, want none", n)
		}
	})
	t.Run("--dry-run", func(t *testing.T) {
		t.Parallel()
		rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
		env := cmdtest.NewEnv(t, rec)

		out, _, err := env.Run(NewCmdControls(env.Factory), append(args, "--dry-run")...)
		if err != nil {
			t.Fatalf("--dry-run error = %v", err)
		}
		if !strings.HasPrefix(out, "Would ") || !strings.Contains(out, controlID) {
			t.Errorf("stdout = %q, want the plan with the ID", out)
		}
		if n := len(rec.Requests("")); n != 0 {
			t.Errorf("sent %d requests, want none", n)
		}
	})
}

// TestControlsGet_StdinAndMissing checks that get reads IDs from stdin with
// "-", and that an ID that matches no control fails after the controls it
// found.
func TestControlsGet_StdinAndMissing(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{
		http.MethodGet + " " + controlsPath: cmdtest.OK(map[string]any{"resources": []any{control}}),
	}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(controlID + "\n\nnope\n" + controlID + "\n"))

	out, _, err := env.Run(NewCmdControls(env.Factory), "get", "-", "--columns", "code", "--no-headers")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 IDs did not match any compliance control: nope") {
		t.Fatalf("error = %v, want ErrIncomplete naming nope", err)
	}
	if out != "1.1\n" {
		t.Errorf("stdout = %q, want the control found", out)
	}
	reqs := rec.Requests(controlsPath)
	if len(reqs) != 1 || strings.Join(reqs[0].Query["ids"], ",") != controlID+",nope" {
		t.Errorf("requests = %+v, want one with ids %s,nope", reqs, controlID)
	}
}

// TestControlsDelete_StdinNeedsYes checks that IDs from stdin need --yes.
func TestControlsDelete_StdinNeedsYes(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(controlID + "\n"))

	_, _, err := env.Run(NewCmdControls(env.Factory), "delete", "-")
	if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
		t.Fatalf("error = %v, want a refusal that names --yes", err)
	}
	if n := len(rec.Requests("")); n != 0 {
		t.Errorf("sent %d requests, want none", n)
	}
}
