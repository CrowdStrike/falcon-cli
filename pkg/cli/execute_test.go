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

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/keychain"
	"github.com/go-openapi/runtime"
	"github.com/spf13/cobra"
	"golang.org/x/oauth2"
)

// newTestRoot builds a small command tree that mirrors falcon's: a root with
// a PersistentPreRunE, a command group, and leaves that fail in each way a
// real command can.
func newTestRoot(preRunErr error) *cobra.Command {
	root := &cobra.Command{
		Use: "falcon",
		PersistentPreRunE: func(*cobra.Command, []string) error {
			return preRunErr
		},
	}
	group := &cobra.Command{Use: "grp", Short: "A command group"}
	root.AddCommand(group)

	leaf := func(use string, err error) *cobra.Command {
		return &cobra.Command{
			Use:  use,
			Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return err },
		}
	}
	group.AddCommand(
		leaf("ok", nil),
		leaf("fail", errors.New("boom")),
		leaf("flagerr", cmdutil.FlagErrorf("--limit must be positive")),
		leaf("cancel", cmdutil.ErrCancel),
		leaf("declined", cmdutil.CancelErrorf("aborted: no hosts were changed")),
		leaf("unauthorized", falcon.HandleAPIError(runtime.NewAPIError("op", nil, 401), "query things")),
		leaf("token-refused", falcon.HandleAPIError(tokenError(http.StatusForbidden), "query things")),
		leaf("token-unavailable", falcon.HandleAPIError(tokenError(http.StatusServiceUnavailable), "query things")),
		leaf("autodiscover-refused", errors.New("Client authentication failed, ensure your client id and client secret are valid")),
	)

	required := leaf("required", nil)
	required.Flags().String("name", "", "a required flag")
	_ = required.MarkFlagRequired("name")

	validated := leaf("validated", nil)
	validated.PreRunE = func(*cobra.Command, []string) error {
		return errors.New("invalid FQL filter")
	}
	group.AddCommand(required, validated)

	cmdutil.MakeGroupsStrict(root)
	return root
}

// tokenError returns the error a gofalcon API call returns when the API
// answers its token request with status.
func tokenError(status int) error {
	return &url.Error{Op: "Get", URL: "https://api.example/x", Err: &oauth2.RetrieveError{
		Response: &http.Response{StatusCode: status},
	}}
}

func TestExecute(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		args      []string
		preRunErr error
		wantCode  int
		wantErr   string // substring of the single "Error:" line
		wantMsg   string // the whole stderr when there is no "Error:" line
		wantUsage bool
	}{
		{name: "success", args: []string{"grp", "ok"}, wantCode: exitOK},
		{name: "runtime error", args: []string{"grp", "fail"}, wantCode: exitError, wantErr: "boom"},
		{name: "flag error from RunE", args: []string{"grp", "flagerr"}, wantCode: exitError, wantErr: "--limit must be positive", wantUsage: true},
		{name: "cancel", args: []string{"grp", "cancel"}, wantCode: exitCancel},
		{name: "declined prompt", args: []string{"grp", "declined"}, wantCode: exitCancel, wantMsg: "aborted: no hosts were changed"},
		{name: "API 401", args: []string{"grp", "unauthorized"}, wantCode: exitAuth, wantErr: "authentication failed (HTTP 401)"},
		{name: "token request refused", args: []string{"grp", "token-refused"}, wantCode: exitAuth, wantErr: "cannot fetch token"},
		{name: "token endpoint down", args: []string{"grp", "token-unavailable"}, wantCode: exitError, wantErr: "cannot fetch token"},
		{name: "autodiscover refused the credentials", args: []string{"grp", "autodiscover-refused"}, wantCode: exitAuth, wantErr: "Client authentication failed"},
		{name: "no credentials", args: []string{"grp", "ok"}, preRunErr: errNoCredentials, wantCode: exitAuth, wantErr: "Authentication is required"},
		{name: "no keychain entry", args: []string{"grp", "ok"}, preRunErr: fmt.Errorf("loading config: %w", keychain.ErrNotFound), wantCode: exitAuth, wantErr: "no client secret in the OS keychain"},
		{name: "pre-run failure is a runtime error", args: []string{"grp", "ok"}, preRunErr: errors.New("reading config file: bad yaml"), wantCode: exitError, wantErr: "bad yaml"},
		{name: "unknown flag", args: []string{"grp", "ok", "--bogus"}, wantCode: exitError, wantErr: "unknown flag: --bogus", wantUsage: true},
		{name: "unexpected argument", args: []string{"grp", "ok", "extra"}, wantCode: exitError, wantErr: "unknown command \"extra\"", wantUsage: true},
		{name: "missing required flag", args: []string{"grp", "required"}, wantCode: exitError, wantErr: "required flag(s) \"name\" not set", wantUsage: true},
		{name: "PreRunE validator", args: []string{"grp", "validated"}, wantCode: exitError, wantErr: "invalid FQL filter", wantUsage: true},
		{name: "unknown top-level command", args: []string{"nope"}, wantCode: exitError, wantErr: "unknown command \"nope\"", wantUsage: true},
		{name: "unknown subcommand", args: []string{"grp", "nope"}, wantCode: exitError, wantErr: "unknown command \"nope\" for \"falcon grp\"", wantUsage: true},
		{name: "subcommand typo suggests", args: []string{"grp", "fial"}, wantCode: exitError, wantErr: "Did you mean this?\n\tfail", wantUsage: true},
		{name: "group alone prints help", args: []string{"grp"}, wantCode: exitOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			root := newTestRoot(tt.preRunErr)
			var stdout, stderr bytes.Buffer
			root.SetOut(&stdout)
			root.SetErr(&stderr)
			root.SetArgs(tt.args)

			if got := execute(context.Background(), root, &stderr); got != tt.wantCode {
				t.Errorf("execute() = %d, want %d; stderr:\n%s", got, tt.wantCode, stderr.String())
			}

			out := stderr.String()
			if tt.wantErr == "" {
				want := ""
				if tt.wantMsg != "" {
					want = tt.wantMsg + "\n"
				}
				if out != want {
					t.Errorf("stderr = %q, want %q", out, want)
				}
				return
			}
			if n := strings.Count(out, "Error:"); n != 1 {
				t.Errorf("stderr has %d \"Error:\" lines, want 1:\n%s", n, out)
			}
			if !strings.Contains(out, tt.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", out, tt.wantErr)
			}
			if got := strings.Contains(out, "Usage:"); got != tt.wantUsage {
				t.Errorf("stderr shows usage = %v, want %v:\n%s", got, tt.wantUsage, out)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty: errors and usage go to stderr", stdout.String())
			}
		})
	}
}

// TestExecute_UsageNamesFailingCommand checks that a usage error prints the
// usage of the command that failed, not the root's.
func TestExecute_UsageNamesFailingCommand(t *testing.T) {
	t.Parallel()

	root := newTestRoot(nil)
	var stderr bytes.Buffer
	root.SetOut(&stderr)
	root.SetErr(&stderr)
	root.SetArgs([]string{"grp", "required"})

	execute(context.Background(), root, &stderr)

	if want := fmt.Sprintf("Usage:\n  %s", "falcon grp required"); !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
}

// TestExecute_Interrupted checks that a command stopped by Ctrl-C exits with
// the cancel code, whatever error the cancelled context made it return.
func TestExecute_Interrupted(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	root := &cobra.Command{Use: "falcon"}
	root.AddCommand(&cobra.Command{
		Use: "wait",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cancel()
			<-cmd.Context().Done()
			return fmt.Errorf("query things: %w", cmd.Context().Err())
		},
	})
	var stderr bytes.Buffer
	root.SetOut(&stderr)
	root.SetErr(&stderr)
	root.SetArgs([]string{"wait"})

	if got := execute(ctx, root, &stderr); got != exitCancel {
		t.Errorf("execute() = %d, want %d", got, exitCancel)
	}
	if stderr.String() != "\n" {
		t.Errorf("stderr = %q, want only a newline", stderr.String())
	}
}

func TestOnInterrupt(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		send  int  // signals to send
		close bool // close the channel instead
		grace time.Duration
		want  bool // want exit called
	}{
		{name: "grace expires", send: 1, grace: time.Millisecond, want: true},
		{name: "second signal", send: 2, grace: time.Hour, want: true},
		{name: "no signal", close: true, grace: time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sig := make(chan os.Signal, 2)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			exited := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				onInterrupt(sig, cancel, func() { close(exited) }, tt.grace)
			}()

			for range tt.send {
				sig <- os.Interrupt
			}
			if tt.close {
				close(sig)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("onInterrupt did not return")
			}

			select {
			case <-exited:
				if !tt.want {
					t.Error("exit called, want not")
				}
			default:
				if tt.want {
					t.Error("exit not called")
				}
			}
			if got := ctx.Err() != nil; got != tt.want {
				t.Errorf("context cancelled = %v, want %v", got, tt.want)
			}
		})
	}
}
