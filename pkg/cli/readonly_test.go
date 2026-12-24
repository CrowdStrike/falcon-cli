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
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/root"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/zalando/go-keyring"
)

// readOnlyRun is what one command line did under the real pre-run hook.
type readOnlyRun struct {
	ran      bool  // the command's RunE was reached
	requests int64 // requests to the fake API
}

// runReadOnly runs `falcon <args>` through the real root command and pre-run
// hook, against a fake API that counts requests. The leaf named by path has
// its RunE replaced, so a command that gets past the hook records that it
// ran and sends nothing.
func runReadOnly(t *testing.T, path []string, args ...string) (readOnlyRun, error) {
	t.Helper()
	viper.Reset()
	config.ConfigFile = ""
	t.Cleanup(func() { viper.Reset(); config.ConfigFile = "" })

	var got readOnlyRun
	var requests atomic.Int64
	api := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))

	f := factory.New("test")
	f.IOStreams.Out = io.Discard
	f.IOStreams.ErrOut = io.Discard
	f.FalconClient = func() (*client.CrowdStrikeAPISpecification, error) { return api, nil }

	rootCmd := root.NewCmdRoot(f, "test")
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.PersistentPreRunE = persistentPreRun(f)
	if len(path) > 0 {
		leaf, _, err := rootCmd.Find(path)
		if err != nil {
			t.Fatalf("no command %v: %v", path, err)
		}
		leaf.RunE = func(*cobra.Command, []string) error {
			got.ran = true
			return nil
		}
	}

	rootCmd.SetArgs(args)
	err := rootCmd.Execute()
	got.requests = requests.Load()
	return got, err
}

func TestReadOnly(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	contain := []string{"hosts", "contain"}
	list := []string{"hosts", "list"}
	run := []string{"rtr", "run"}
	creds := map[string]string{"FALCON_CLIENT_ID": "id", "FALCON_CLIENT_SECRET": "secret"}

	tests := []struct {
		name        string
		path        []string // the command whose RunE is replaced
		args        []string
		env         map[string]string // set after the credentials
		noCreds     bool              // run without FALCON_CLIENT_ID/SECRET
		file        string
		wantRefused bool   // want an error that wraps cmdutil.ErrReadOnly
		wantErr     string // want an error with this text, not ErrReadOnly
	}{
		{name: "off by default", path: contain, args: []string{"hosts", "contain", "x", "--yes"}},
		{name: "flag refuses a write", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--read-only"}, wantRefused: true},
		{name: "env refuses a write", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, env: map[string]string{"FALCON_READ_ONLY": "true"}, wantRefused: true},
		{name: "env 1 refuses a write", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, env: map[string]string{"FALCON_READ_ONLY": "1"}, wantRefused: true},
		{name: "env yes is an error", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, env: map[string]string{"FALCON_READ_ONLY": "yes"}, wantErr: `invalid read_only value "yes" (from FALCON_READ_ONLY): must be true or false`},
		{name: "env on is an error", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, env: map[string]string{"FALCON_READ_ONLY": "on"}, wantErr: `invalid read_only value "on" (from FALCON_READ_ONLY)`},
		{name: "env yes stops a read command", path: list, args: []string{"hosts", "list"}, env: map[string]string{"FALCON_READ_ONLY": "yes"}, wantErr: `invalid read_only value "yes"`},
		{name: "env empty is unset", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, env: map[string]string{"FALCON_READ_ONLY": ""}},
		{name: "env empty falls back to the file", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, env: map[string]string{"FALCON_READ_ONLY": ""}, file: "falcon:\n  read_only: true\n", wantRefused: true},
		{name: "file yes is an error", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, file: "falcon:\n  read_only: yes\n", wantErr: `invalid read_only value "yes" (from read_only in the falcon section of `},
		{name: "file maybe is an error", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, file: "falcon:\n  read_only: maybe\n", wantErr: `invalid read_only value "maybe"`},
		{name: "file maybe in a profile names the profile", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--profile", "eu"}, file: "eu:\n  read_only: maybe\n", wantErr: `(from read_only in the eu section of `},
		{name: "file quoted true refuses a write", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, file: "falcon:\n  read_only: \"true\"\n", wantRefused: true},
		{name: "file empty is unset", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, file: "falcon:\n  read_only:\n"},
		{name: "file empty string is unset", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, file: "falcon:\n  read_only: \"\"\n"},
		{name: "bad value lets version run", args: []string{"version"}, env: map[string]string{"FALCON_READ_ONLY": "yes"}},
		{name: "bad value lets help run", args: []string{"help", "hosts"}, file: "falcon:\n  read_only: maybe\n"},
		{name: "env false allows a write", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, env: map[string]string{"FALCON_READ_ONLY": "false"}},
		{name: "file bool in the falcon section", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, file: "falcon:\n  read_only: true\n", wantRefused: true},
		{name: "file in a profile", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--profile", "ro"}, file: "ro:\n  read_only: true\n", wantRefused: true},
		{name: "other profile is not read-only", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, file: "falcon:\n  cloud: us-1\nro:\n  read_only: true\n"},
		{name: "profile inherits it from falcon", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--profile", "eu"}, file: "falcon:\n  read_only: true\neu:\n  cloud: eu-1\n", wantRefused: true},
		{name: "profile overrides falcon", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--profile", "eu"}, file: "falcon:\n  read_only: true\neu:\n  read_only: false\n"},
		{name: "flag false overrides the file", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--read-only=false"}, file: "falcon:\n  read_only: true\n"},
		{name: "flag false overrides env", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--read-only=false"}, env: map[string]string{"FALCON_READ_ONLY": "true"}},
		{name: "env false overrides the file", path: contain, args: []string{"hosts", "contain", "x", "--yes"}, env: map[string]string{"FALCON_READ_ONLY": "false"}, file: "falcon:\n  read_only: true\n"},
		{name: "read command runs", path: list, args: []string{"hosts", "list", "--read-only"}},
		{name: "dry-run runs", path: contain, args: []string{"hosts", "contain", "x", "--dry-run", "--read-only"}},
		{name: "dry-run=false is refused", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--dry-run=false", "--read-only"}, wantRefused: true},
		{name: "refused before the credentials check", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--read-only"}, noCreds: true, wantRefused: true},
		{name: "refused before the vault", path: contain, args: []string{"hosts", "contain", "x", "--yes", "--read-only"}, file: "falcon:\n  aws_secret_name: s\n", wantRefused: true},
		{name: "version runs", args: []string{"version", "--read-only"}},
		{name: "help runs", args: []string{"help", "hosts", "contain", "--read-only"}},
		{name: "command help runs", args: []string{"hosts", "contain", "--help", "--read-only"}},
		{name: "rtr run at the default level runs", path: run, args: []string{"rtr", "run", "--host", "x", "--command", "ps", "--yes", "--read-only"}},
		{name: "rtr run at level read-only runs", path: run, args: []string{"rtr", "run", "--host", "x", "--command", "ps", "--level", "READ-ONLY", "--yes", "--read-only"}},
		{name: "rtr run as admin is refused", path: run, args: []string{"rtr", "run", "--host", "x", "--command", "ps", "--level", "admin", "--yes", "--read-only"}, wantRefused: true},
		{name: "rtr run as active-responder is refused", path: run, args: []string{"rtr", "run", "--host", "x", "--command", "ps", "--level", "active-responder", "--yes"}, env: map[string]string{"FALCON_READ_ONLY": "true"}, wantRefused: true},
		{name: "rtr run as admin with dry-run runs", path: run, args: []string{"rtr", "run", "--host", "x", "--command", "ps", "--level", "admin", "--dry-run", "--read-only"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyring.MockInit()
			fakeVault(t, nil, errors.New("the vault must not be read"))
			home := isolateEnv(t)
			if !tt.noCreds {
				for k, v := range creds {
					t.Setenv(k, v)
				}
			}
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			if tt.file != "" {
				writeFile(t, filepath.Join(home, ".falcon", "config.yaml"), tt.file)
			}

			got, err := runReadOnly(t, tt.path, tt.args...)
			switch {
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || errors.Is(err, cmdutil.ErrReadOnly) {
					t.Fatalf("Execute(%v) error = %v, want one that contains %q", tt.args, err, tt.wantErr)
				}
				if got.ran || got.requests != 0 {
					t.Errorf("command ran = %v and sent %d requests after a bad read_only, want neither", got.ran, got.requests)
				}
			case tt.wantRefused:
				if !errors.Is(err, cmdutil.ErrReadOnly) {
					t.Fatalf("Execute(%v) error = %v, want cmdutil.ErrReadOnly", tt.args, err)
				}
				if got.ran || got.requests != 0 {
					t.Errorf("refused command ran = %v and sent %d requests, want neither", got.ran, got.requests)
				}
			default:
				if err != nil {
					t.Fatalf("Execute(%v) error = %v, want nil", tt.args, err)
				}
				if tt.path != nil && !got.ran {
					t.Errorf("Execute(%v) didn't run the command", tt.args)
				}
			}
		})
	}
}

// TestReadOnlyMessage checks the text of the refusal and of a bad read_only
// value, and that execute prints it once, without the usage, with exit
// status 1.
func TestReadOnlyMessage(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	keyring.MockInit()
	isolateEnv(t)

	tests := []struct {
		name string
		env  string // FALCON_READ_ONLY
		args []string
		want string
	}{
		{
			name: "write command",
			env:  "true",
			args: []string{"hosts", "contain", "x", "--yes"},
			want: "Error: falcon hosts contain changes tenant state, and read-only mode is on " +
				"(--read-only, FALCON_READ_ONLY or read_only in the config); use --dry-run to preview the change\n",
		},
		{
			name: "rtr run as admin",
			env:  "true",
			args: []string{"rtr", "run", "--host", "x", "--command", "ps", "--level", "admin", "--yes"},
			want: "Error: falcon rtr run changes tenant state, and read-only mode is on " +
				"(--read-only, FALCON_READ_ONLY or read_only in the config); use --dry-run to preview the change, " +
				"or --level read-only\n",
		},
		{
			name: "bad value",
			env:  "yes",
			args: []string{"hosts", "list"},
			want: "Error: invalid read_only value \"yes\" (from FALCON_READ_ONLY): must be true or false\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("FALCON_READ_ONLY", tt.env)
			viper.Reset()
			config.ConfigFile = ""
			t.Cleanup(func() { viper.Reset(); config.ConfigFile = "" })
			f := factory.New("test")
			f.IOStreams.Out = io.Discard
			f.IOStreams.ErrOut = io.Discard
			rootCmd := root.NewCmdRoot(f, "test")
			rootCmd.PersistentPreRunE = persistentPreRun(f)
			rootCmd.SetArgs(tt.args)
			var stderr bytes.Buffer
			if code := execute(t.Context(), rootCmd, &stderr); code != exitError {
				t.Errorf("execute(%v) = %d, want %d", tt.args, code, exitError)
			}
			if stderr.String() != tt.want {
				t.Errorf("execute(%v) printed:\n%s\nwant:\n%s", tt.args, stderr.String(), tt.want)
			}
		})
	}
}
