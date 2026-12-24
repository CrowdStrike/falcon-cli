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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/root"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/keychain"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/zalando/go-keyring"
)

// seen records what a leaf command observed after initConfig ran.
type seen struct {
	clientID   string
	verbose    bool
	configFile string
}

// runLeaf runs `falcon leaf <args>` through the real root command with
// initConfig as the pre-run hook, and returns what capture saw in the leaf.
func runLeaf[T any](t *testing.T, capture func() T, args ...string) (T, error) {
	t.Helper()

	viper.Reset()
	config.ConfigFile = ""
	t.Cleanup(func() {
		viper.Reset()
		config.ConfigFile = ""
	})

	var got T
	rootCmd := root.NewCmdRoot(factory.New("test"), "test")
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		return initConfig(cmd)
	}
	rootCmd.AddCommand(&cobra.Command{
		Use: "leaf",
		RunE: func(_ *cobra.Command, _ []string) error {
			got = capture()
			return nil
		},
	})
	rootCmd.SetArgs(append([]string{"leaf"}, args...))

	return got, rootCmd.Execute()
}

func captureSeen() seen {
	return seen{
		clientID:   viper.GetString(viper.GetString("profile") + ".client_id"),
		verbose:    viper.GetBool("verbose"),
		configFile: config.ConfigFile,
	}
}

// isolateEnv points HOME at an empty directory and clears every FALCON_* var
// this test reads, so the developer's shell and config file can't leak in.
func isolateEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, k := range []string{
		"FALCON_CONFIG", "FALCON_VERBOSE", "FALCON_PROFILE",
		"FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_BASE_URL",
		"FALCON_CID", "FALCON_MEMBER_CID", "FALCON_CLOUD", "FALCON_PAGE_SIZE", "FALCON_READ_ONLY",
		"FALCON_AWS_SECRET_NAME", "FALCON_AWS_SECRET_REGION", "FALCON_AZURE_VAULT_NAME",
		"FALCON_AZURE_MANAGED_IDENTITY_CLIENT_ID", "FALCON_GCP_PROJECT_ID",
		"FALCON_OCI_VAULT_NAME", "FALCON_OCI_COMPARTMENT_ID",
	} {
		t.Setenv(k, "")
	}
	return home
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSetupLogging(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	tests := []struct {
		name      string
		verbose   bool
		wantDebug bool
	}{
		{name: "verbose", verbose: true, wantDebug: true},
		{name: "quiet", verbose: false, wantDebug: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			setupLogging(&buf, tt.verbose)

			slog.Debug("debug-probe")
			slog.Warn("warn-probe")

			out := buf.String()
			if got := strings.Contains(out, "debug-probe"); got != tt.wantDebug {
				t.Errorf("debug message logged = %v, want %v; output:\n%s", got, tt.wantDebug, out)
			}
			if !strings.Contains(out, "warn-probe") {
				t.Errorf("warn message missing; output:\n%s", out)
			}
		})
	}
}

func TestInitConfig(t *testing.T) {
	tests := []struct {
		name string
		// args are passed to the leaf; "$ALT" and "$MISSING" are replaced
		// with the alternate and a nonexistent config file path.
		args    []string
		env     map[string]string
		want    seen
		wantErr bool
	}{
		{
			name: "default file",
			want: seen{clientID: "from-home", configFile: "$HOME_CFG"},
		},
		{
			name: "config flag",
			args: []string{"--config", "$ALT"},
			want: seen{clientID: "from-alt", configFile: "$ALT"},
		},
		{
			name: "config env",
			env:  map[string]string{"FALCON_CONFIG": "$ALT"},
			want: seen{clientID: "from-alt", configFile: "$ALT"},
		},
		{
			name: "config flag beats env",
			args: []string{"--config", "$ALT"},
			env:  map[string]string{"FALCON_CONFIG": "$MISSING"},
			want: seen{clientID: "from-alt", configFile: "$ALT"},
		},
		{
			name: "config file without extension",
			args: []string{"--config", "$NOEXT"},
			want: seen{clientID: "from-noext", configFile: "$NOEXT"},
		},
		{
			name: "profile from config flag",
			args: []string{"--config", "$ALT", "--profile", "other"},
			want: seen{clientID: "from-alt-other", configFile: "$ALT"},
		},
		{
			name:    "missing explicit config file",
			args:    []string{"--config", "$MISSING"},
			wantErr: true,
		},
		{
			name: "verbose flag on subcommand",
			args: []string{"--verbose"},
			want: seen{clientID: "from-home", configFile: "$HOME_CFG", verbose: true},
		},
		{
			name: "verbose env",
			env:  map[string]string{"FALCON_VERBOSE": "true"},
			want: seen{clientID: "from-home", configFile: "$HOME_CFG", verbose: true},
		},
		{
			name: "verbose flag beats env",
			args: []string{"--verbose=false"},
			env:  map[string]string{"FALCON_VERBOSE": "true"},
			want: seen{clientID: "from-home", configFile: "$HOME_CFG"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := isolateEnv(t)
			dir := t.TempDir()
			paths := map[string]string{
				"$HOME_CFG": filepath.Join(home, ".falcon", "config.yaml"),
				"$ALT":      filepath.Join(dir, "alt.yaml"),
				"$NOEXT":    filepath.Join(dir, "falconrc"),
				"$MISSING":  filepath.Join(dir, "missing.yaml"),
			}
			writeFile(t, paths["$HOME_CFG"], "falcon:\n  client_id: from-home\n")
			writeFile(t, paths["$ALT"], "falcon:\n  client_id: from-alt\nother:\n  client_id: from-alt-other\n")
			writeFile(t, paths["$NOEXT"], "falcon:\n  client_id: from-noext\n")

			expand := func(s string) string {
				if p, ok := paths[s]; ok {
					return p
				}
				return s
			}
			args := make([]string, len(tt.args))
			for i, a := range tt.args {
				args[i] = expand(a)
			}
			for k, v := range tt.env {
				t.Setenv(k, expand(v))
			}

			got, err := runLeaf(t, captureSeen, args...)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Execute() = nil error, want error; leaf saw %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}

			want := tt.want
			want.configFile = expand(want.configFile)
			if got != want {
				t.Errorf("leaf saw %+v, want %+v", got, want)
			}
		})
	}
}

// runHook runs `falcon <args>` through the real root command and pre-run hook,
// with a no-op RunE on the leaf command so that nothing calls the API.
func runHook(t *testing.T, args ...string) (string, error) {
	t.Helper()

	viper.Reset()
	config.ConfigFile = ""
	t.Cleanup(func() {
		viper.Reset()
		config.ConfigFile = ""
	})

	f := factory.New("test")
	f.IOStreams.Out = io.Discard
	var errOut bytes.Buffer
	f.IOStreams.ErrOut = &errOut

	rootCmd := root.NewCmdRoot(f, "test")
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SetErr(&errOut)
	rootCmd.PersistentPreRunE = persistentPreRun(f)

	leaf := &cobra.Command{Use: "leaf", RunE: func(*cobra.Command, []string) error { return nil }}
	rootCmd.AddCommand(leaf)

	rootCmd.SetArgs(args)
	err := rootCmd.Execute()
	return errOut.String(), err
}

func TestPersistentPreRunAuth(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	const creds = "falcon:\n  client_id: id-from-file\n  client_secret: secret-from-file\n" +
		"other:\n  client_id: id-from-other\n  client_secret: secret-from-other\n"
	const broken = "falcon: [\n"

	tests := []struct {
		name     string
		args     []string
		env      map[string]string
		file     string
		wantAuth bool   // want the auth help error
		wantErr  string // want an error that contains this
		wantOut  string // the stderr output to expect (default: nothing)
	}{
		{name: "no credentials", args: []string{"leaf"}, wantAuth: true},
		{name: "only client id", args: []string{"leaf"}, env: map[string]string{"FALCON_CLIENT_ID": "id"}, wantAuth: true},
		{
			name: "env credentials",
			args: []string{"leaf"},
			env:  map[string]string{"FALCON_CLIENT_ID": "id", "FALCON_CLIENT_SECRET": "secret"},
		},
		{name: "flag credentials", args: []string{"leaf", "--client-id", "id", "--client-secret", "secret"}},
		{name: "config file credentials", args: []string{"leaf"}, file: creds},
		{name: "profile from config file", args: []string{"leaf", "--profile", "other"}, file: creds},
		{name: "missing profile", args: []string{"leaf", "--profile", "nosuch"}, file: creds, wantErr: `profile "nosuch" not found`},
		{name: "profile inherits credentials", args: []string{"leaf", "--profile", "eu"}, file: creds + "eu:\n  cloud: eu-1\n"},
		{
			name: "default_profile inherits credentials",
			args: []string{"leaf"},
			file: "falcon:\n  client_id: id\n  client_secret: secret\n  default_profile: eu\neu:\n  cloud: eu-1\n",
		},
		{name: "profile falcon", args: []string{"leaf", "--profile", "falcon"}, file: creds},
		{name: "empty profile", args: []string{"leaf", "--profile", ""}, file: creds},
		{name: "broken file", args: []string{"leaf"}, file: broken, wantErr: "reading config file"},
		{name: "version without credentials", args: []string{"version"}},
		{name: "completion without credentials", args: []string{"completion", "zsh"}},
		{name: "help without credentials", args: []string{"help"}},
		{name: "subcommand help without credentials", args: []string{"alerts", "--help"}},
		{
			name:    "flag value completion without credentials",
			args:    []string{"__complete", "alerts", "list", "--product", ""},
			wantOut: "Completion ended with directive: ShellCompDirectiveNoFileComp\n", // Cobra's own line
		},
		// Commands that don't need auth ignore config errors and print nothing.
		{name: "version with a broken file", args: []string{"version"}, file: broken},
		{name: "version with a missing profile", args: []string{"version", "--profile", "nosuch"}, file: creds},
		{name: "version with a missing config file", args: []string{"version", "--config", "$MISSING"}},
		{name: "completion with a broken file", args: []string{"completion", "zsh"}, file: broken},
		{name: "help with a missing profile", args: []string{"help", "--profile", "nosuch"}},
		{name: "version with a bad credential_store", args: []string{"version"}, file: "falcon:\n  client_id: id\n  credential_store: bogus\n"},
		{name: "bad credential_store", args: []string{"leaf"}, file: "falcon:\n  client_id: id\n  credential_store: bogus\n", wantErr: `credential_store "bogus"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyring.MockInit()
			home := isolateEnv(t)
			if tt.file != "" {
				writeFile(t, filepath.Join(home, ".falcon", "config.yaml"), tt.file)
			}
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			args := make([]string, len(tt.args))
			for i, a := range tt.args {
				args[i] = strings.ReplaceAll(a, "$MISSING", filepath.Join(home, "missing.yaml"))
			}

			errOut, err := runHook(t, args...)
			switch {
			case tt.wantAuth:
				if !errors.Is(err, errNoCredentials) {
					t.Fatalf("Execute(%v) error = %v, want auth help", args, err)
				}
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Execute(%v) error = %v, want it to contain %q", args, err, tt.wantErr)
				}
			default:
				if err != nil {
					t.Fatalf("Execute(%v) error = %v, want nil", args, err)
				}
				if errOut != tt.wantOut {
					t.Errorf("Execute(%v) wrote %q to stderr, want %q", args, errOut, tt.wantOut)
				}
			}
		})
	}
}

// TestPersistentPreRunKeychain runs the pre-run hook against a fake OS
// keychain: a command that needs auth reads the secret from it, and one
// that doesn't never touches it.
func TestPersistentPreRunKeychain(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	const file = "falcon:\n  client_id: id\n  credential_store: keychain\n"
	errLocked := errors.New("keychain is locked")

	tests := []struct {
		name     string
		args     []string
		stored   string // the secret in the keychain for "falcon"
		mockErr  error
		wantCode int // what execute would exit with; 0 means success
		wantErr  string
	}{
		{name: "secret from the keychain", args: []string{"leaf"}, stored: "secret"},
		{name: "no keychain entry", args: []string{"leaf"}, wantCode: exitAuth, wantErr: "no client secret in the OS keychain"},
		{name: "locked keychain", args: []string{"leaf"}, mockErr: errLocked, wantCode: exitError, wantErr: "keychain is locked"},
		{name: "version with a locked keychain", args: []string{"version"}, mockErr: errLocked},
		{name: "help with a locked keychain", args: []string{"help"}, mockErr: errLocked},
		{name: "flag secret skips the keychain", args: []string{"leaf", "--client-secret", "flag-secret"}, mockErr: errLocked},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyring.MockInit()
			if tt.stored != "" {
				if err := keyring.Set(keychain.Service, "falcon", tt.stored); err != nil {
					t.Fatal(err)
				}
			}
			if tt.mockErr != nil {
				keyring.MockInitWithError(tt.mockErr)
			}
			home := isolateEnv(t)
			writeFile(t, filepath.Join(home, ".falcon", "config.yaml"), file)

			_, err := runHook(t, tt.args...)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Execute(%v) error = %v, want nil", tt.args, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Execute(%v) error = %v, want it to contain %q", tt.args, err, tt.wantErr)
			}
			if isAuth := errors.Is(err, keychain.ErrNotFound); isAuth != (tt.wantCode == exitAuth) {
				t.Errorf("errors.Is(err, keychain.ErrNotFound) = %v, want exit code %d", isAuth, tt.wantCode)
			}
		})
	}
}

// resolved is what NewConfig and PageSize returned inside a leaf command.
type resolved struct {
	clientID, clientSecret, memberCID, cloud string
	pageSize                                 int64
}

func captureResolved() resolved {
	cfg, _ := config.NewConfig() // NewConfig never returns an error
	return resolved{cfg.ClientID, cfg.ClientSecret, cfg.MemberCID, cfg.Cloud, config.PageSize()}
}

func TestConfigLayout(t *testing.T) {
	const base = "falcon:\n  client_id: base-id\n  client_secret: base-secret\n" +
		"  member_cid: base-child\n  cloud: us-1\n  page_size: 50\n"
	const defaultEU = "  default_profile: eu\n" // appended to base, so it sits under falcon:
	const eu = "eu:\n  cloud: eu-1\n"
	const us = "us:\n  cloud: us-2\n"

	baseWant := resolved{"base-id", "base-secret", "base-child", "us-1", 50}
	with := func(f func(*resolved)) resolved { r := baseWant; f(&r); return r }

	tests := []struct {
		name    string
		file    string // "" means no config file
		args    []string
		env     map[string]string
		want    resolved
		wantErr string
	}{
		{name: "falcon: only", file: base, want: baseWant},
		{
			name: "profile inherits the rest", file: base + eu, args: []string{"--profile", "eu"},
			want: with(func(r *resolved) { r.cloud = "eu-1" }),
		},
		{
			name: "profile overrides the secret", file: base + "eu:\n  client_secret: eu-secret\n",
			args: []string{"--profile", "eu"}, want: with(func(r *resolved) { r.clientSecret = "eu-secret" }),
		},
		{
			name: "empty value stops inheritance", file: base + "eu:\n  member_cid: \"\"\n",
			args: []string{"--profile", "eu"}, want: with(func(r *resolved) { r.memberCID = "" }),
		},
		{
			name: "profile page_size", file: base + "eu:\n  page_size: 100\n",
			args: []string{"--profile", "eu"}, want: with(func(r *resolved) { r.pageSize = 100 }),
		},
		{
			name: "default_profile", file: base + defaultEU + eu,
			want: with(func(r *resolved) { r.cloud = "eu-1" }),
		},
		{
			name: "FALCON_PROFILE beats default_profile", file: base + defaultEU + eu + us,
			env: map[string]string{"FALCON_PROFILE": "us"}, want: with(func(r *resolved) { r.cloud = "us-2" }),
		},
		{
			name: "--profile beats FALCON_PROFILE", file: base + eu + us, args: []string{"--profile", "eu"},
			env: map[string]string{"FALCON_PROFILE": "us"}, want: with(func(r *resolved) { r.cloud = "eu-1" }),
		},
		{name: `--profile "" selects falcon:`, file: base + defaultEU + eu, args: []string{"--profile", ""}, want: baseWant},
		{name: "--profile falcon selects falcon:", file: base + defaultEU + eu, args: []string{"--profile", "falcon"}, want: baseWant},
		{
			name: "profile name in any case", file: base + eu, args: []string{"--profile", "EU"},
			want: with(func(r *resolved) { r.cloud = "eu-1" }),
		},
		{
			name: "env beats profile", file: base + eu, args: []string{"--profile", "eu"},
			env: map[string]string{"FALCON_CLOUD": "us-2"}, want: with(func(r *resolved) { r.cloud = "us-2" }),
		},
		{
			name: "flag beats env", file: base + eu, args: []string{"--profile", "eu", "--cloud", "us-gov-1"},
			env: map[string]string{"FALCON_CLOUD": "us-2"}, want: with(func(r *resolved) { r.cloud = "us-gov-1" }),
		},
		{
			name: "FALCON_PAGE_SIZE beats the file", file: base, env: map[string]string{"FALCON_PAGE_SIZE": "5"},
			want: with(func(r *resolved) { r.pageSize = 5 }),
		},
		{name: "no file", want: resolved{cloud: "autodiscover", pageSize: config.DefaultPageSize}},
		{name: "missing profile", file: base, args: []string{"--profile", "nosuch"}, wantErr: `profile "nosuch" not found in`},
		{name: "missing default_profile", file: base + "  default_profile: nosuch\n", wantErr: `profile "nosuch" not found in`},
		{name: "empty profile block", file: base + "eu:\n", args: []string{"--profile", "eu"}, wantErr: `profile "eu" not found in`},
		{name: "profile without a file", args: []string{"--profile", "eu"}, wantErr: "no config file was found"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := isolateEnv(t)
			if tt.file != "" {
				writeFile(t, filepath.Join(home, ".falcon", "config.yaml"), tt.file)
			}
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			got, err := runLeaf(t, captureResolved, tt.args...)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Execute() error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("resolved %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestConfigSecretPair checks that a profile inherits client_secret and
// credential_store from falcon: together, or not at all.
func TestConfigSecretPair(t *testing.T) {
	const base = "falcon:\n  client_id: id\n  client_secret: base-secret\n"
	const baseKeychain = "falcon:\n  client_id: id\n  credential_store: keychain\n"

	type secret struct{ clientSecret, store, section string }
	capture := func() secret {
		cfg, err := config.NewConfig()
		if err != nil {
			return secret{store: "error: " + err.Error()}
		}
		return secret{cfg.ClientSecret, cfg.CredentialStore, cfg.SecretSection}
	}

	tests := []struct {
		name string
		file string
		args []string
		env  map[string]string
		want secret
	}{
		{name: "falcon: in the file", file: base, want: secret{"base-secret", "", "falcon"}},
		{name: "falcon: in the keychain", file: baseKeychain, want: secret{"", "keychain", "falcon"}},
		{
			name: "profile inherits a file secret", file: base + "eu:\n  cloud: eu-1\n",
			args: []string{"--profile", "eu"}, want: secret{"base-secret", "", "falcon"},
		},
		{
			name: "profile inherits the keychain", file: baseKeychain + "eu:\n  cloud: eu-1\n",
			args: []string{"--profile", "eu"}, want: secret{"", "keychain", "falcon"},
		},
		{
			name: "profile keychain hides the global file secret", file: base + "eu:\n  credential_store: keychain\n",
			args: []string{"--profile", "eu"}, want: secret{"", "keychain", "eu"},
		},
		{
			name: "profile file secret hides the global keychain", file: baseKeychain + "eu:\n  client_secret: eu-secret\n",
			args: []string{"--profile", "eu"}, want: secret{"eu-secret", "", "eu"},
		},
		{
			name: "profile name in any case", file: base + "EU:\n  credential_store: Keychain\n",
			args: []string{"--profile", "Eu"}, want: secret{"", "keychain", "eu"},
		},
		{
			name: "env secret with a keychain store", file: baseKeychain,
			env: map[string]string{"FALCON_CLIENT_SECRET": "env-secret"}, want: secret{"env-secret", "keychain", "falcon"},
		},
		{
			name: "a profile vault setting hides the global file secret", file: base + "eu:\n  gcp_project_id: proj\n",
			args: []string{"--profile", "eu"}, want: secret{"", "", "eu"},
		},
		{
			name: "profile inherits a vault store", file: "falcon:\n  credential_store: vault\n  gcp_project_id: proj\neu:\n  cloud: eu-1\n",
			args: []string{"--profile", "eu"}, want: secret{"", "vault", "falcon"},
		},
		{
			name: "unknown store", file: "falcon:\n  credential_store: bogus\n",
			want: secret{store: `error: credential_store "bogus" in section "falcon": use file, keychain or vault`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := isolateEnv(t)
			writeFile(t, filepath.Join(home, ".falcon", "config.yaml"), tt.file)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			got, err := runLeaf(t, capture, tt.args...)
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestConfigFormats(t *testing.T) {
	// Each file sets the credentials in falcon: and only the cloud in eu, so
	// --profile eu shows both the format's sections and the falcon: fallback.
	files := map[string]string{
		"config.yaml": "falcon:\n  client_id: id\n  client_secret: secret\neu:\n  cloud: eu-1\n",
		"config":      "falcon:\n  client_id: id\n  client_secret: secret\neu:\n  cloud: eu-1\n",
		"config.json": `{"falcon": {"client_id": "id", "client_secret": "secret"}, "eu": {"cloud": "eu-1"}}`,
		"config.toml": "[falcon]\nclient_id = \"id\"\nclient_secret = \"secret\"\n[eu]\ncloud = \"eu-1\"\n",
		"config.ini":  "[falcon]\nclient_id = id\nclient_secret = secret\n[eu]\ncloud = eu-1\n",
	}
	want := resolved{clientID: "id", clientSecret: "secret", cloud: "eu-1", pageSize: config.DefaultPageSize}

	for name, content := range files {
		for _, how := range []string{"--config", "default search"} {
			t.Run(name+" "+how, func(t *testing.T) {
				home := isolateEnv(t)
				path := filepath.Join(home, ".falcon", name)
				writeFile(t, path, content)

				args := []string{"--profile", "eu"}
				if how == "--config" {
					args = append(args, "--config", path)
				}
				got, err := runLeaf(t, captureResolved, args...)
				if err != nil {
					t.Fatalf("Execute() error = %v", err)
				}
				if got != want {
					t.Errorf("resolved %+v, want %+v", got, want)
				}
			})
		}
	}
}

func TestFindConfigFile(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		want  string
	}{
		{name: "none"},
		{name: "yaml first", files: []string{"config.toml", "config.yaml", "config.json"}, want: "config.yaml"},
		{name: "yml before json", files: []string{"config.json", "config.yml"}, want: "config.yml"},
		{name: "json before toml", files: []string{"config.toml", "config.json"}, want: "config.json"},
		{name: "toml before ini", files: []string{"config.ini", "config.toml"}, want: "config.toml"},
		{name: "no extension last", files: []string{"config", "config.ini"}, want: "config.ini"},
		{name: "no extension", files: []string{"config"}, want: "config"},
		{name: "unsupported format ignored", files: []string{"config.hcl", "config.properties"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for _, f := range tt.files {
				writeFile(t, filepath.Join(dir, f), "")
			}
			want := ""
			if tt.want != "" {
				want = filepath.Join(dir, tt.want)
			}
			if got := findConfigFile(dir); got != want {
				t.Errorf("findConfigFile() = %q, want %q", got, want)
			}
		})
	}
}

// TestConfigFileRecordedWhenBroken checks that initConfig records the config
// file even when it fails to parse, so auth config refuses to save instead of
// writing a second file beside it.
func TestConfigFileRecordedWhenBroken(t *testing.T) {
	home := isolateEnv(t)
	path := filepath.Join(home, ".falcon", "config.json")
	writeFile(t, path, `{"falcon": `)

	viper.Reset()
	config.ConfigFile = ""
	t.Cleanup(func() { viper.Reset(); config.ConfigFile = "" })

	rootCmd := root.NewCmdRoot(factory.New("test"), "test")
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		return initConfig(cmd)
	}
	rootCmd.AddCommand(&cobra.Command{Use: "leaf", RunE: func(*cobra.Command, []string) error { return nil }})
	rootCmd.SetArgs([]string{"leaf"})

	if err := rootCmd.Execute(); err == nil || !strings.Contains(err.Error(), "reading config file") {
		t.Fatalf("Execute() error = %v, want a reading config file error", err)
	}
	if config.ConfigFile != path {
		t.Errorf("config.ConfigFile = %q, want %q", config.ConfigFile, path)
	}
}

// TestPersistentPreRunConfig checks the Config that commands get after the
// pre-run hook, for the settings that pick the API host: flag, then env, then
// the active profile in the config file.
func TestPersistentPreRunConfig(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	const file = "falcon:\n  client_id: id\n  client_secret: secret\n  base_url: https://file.example\n" +
		"other:\n  client_id: id\n  client_secret: secret\n  base_url: https://other.example\n"

	tests := []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{name: "config file", want: "https://file.example"},
		{name: "env over file", env: map[string]string{"FALCON_BASE_URL": "https://env.example"}, want: "https://env.example"},
		{
			name: "flag over env",
			args: []string{"--base-url", "https://flag.example"},
			env:  map[string]string{"FALCON_BASE_URL": "https://env.example"},
			want: "https://flag.example",
		},
		{name: "--profile", args: []string{"--profile", "other"}, want: "https://other.example"},
		{name: "FALCON_PROFILE", env: map[string]string{"FALCON_PROFILE": "other"}, want: "https://other.example"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := isolateEnv(t)
			writeFile(t, filepath.Join(home, ".falcon", "config.yaml"), file)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			viper.Reset()
			config.ConfigFile = ""
			t.Cleanup(func() {
				viper.Reset()
				config.ConfigFile = ""
			})

			f := factory.New("test")
			f.IOStreams.Out = io.Discard
			f.IOStreams.ErrOut = io.Discard
			rootCmd := root.NewCmdRoot(f, "test")
			rootCmd.SetOut(io.Discard)
			rootCmd.SetErr(io.Discard)
			rootCmd.PersistentPreRunE = persistentPreRun(f)

			var got config.Config
			rootCmd.AddCommand(&cobra.Command{
				Use: "leaf",
				RunE: func(*cobra.Command, []string) error {
					var err error
					got, err = f.Config()
					return err
				},
			})
			rootCmd.SetArgs(append([]string{"leaf"}, tt.args...))
			if err := rootCmd.Execute(); err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if got.BaseURL != tt.want {
				t.Errorf("BaseURL = %q, want %q", got.BaseURL, tt.want)
			}
		})
	}
}
