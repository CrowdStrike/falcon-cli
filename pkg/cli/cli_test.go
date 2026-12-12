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
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// seen records what a leaf command observed after initConfig ran.
type seen struct {
	clientID   string
	verbose    bool
	configFile string
}

// runLeaf runs `falcon leaf <args>` through the real root command with
// initConfig as the pre-run hook, and returns what the leaf saw.
func runLeaf(t *testing.T, args ...string) (seen, error) {
	t.Helper()

	viper.Reset()
	config.ConfigFile = ""
	t.Cleanup(func() {
		viper.Reset()
		config.ConfigFile = ""
	})

	var got seen
	rootCmd := root.NewCmdRoot(factory.New("test"), "test")
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		return initConfig(cmd)
	}
	rootCmd.AddCommand(&cobra.Command{
		Use: "leaf",
		RunE: func(_ *cobra.Command, _ []string) error {
			got = seen{
				clientID:   viper.GetString(viper.GetString("profile") + ".client_id"),
				verbose:    viper.GetBool("verbose"),
				configFile: config.ConfigFile,
			}
			return nil
		},
	})
	rootCmd.SetArgs(append([]string{"leaf"}, args...))

	return got, rootCmd.Execute()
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
			writeFile(t, paths["$HOME_CFG"], "default:\n  client_id: from-home\n")
			writeFile(t, paths["$ALT"], "default:\n  client_id: from-alt\nother:\n  client_id: from-alt-other\n")
			writeFile(t, paths["$NOEXT"], "default:\n  client_id: from-noext\n")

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

			got, err := runLeaf(t, args...)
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
func runHook(t *testing.T, args ...string) error {
	t.Helper()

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

	leaf := &cobra.Command{Use: "leaf", RunE: func(*cobra.Command, []string) error { return nil }}
	rootCmd.AddCommand(leaf)

	rootCmd.SetArgs(args)
	return rootCmd.Execute()
}

func TestPersistentPreRunAuth(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	const creds = "default:\n  client_id: id-from-file\n  client_secret: secret-from-file\n" +
		"other:\n  client_id: id-from-other\n  client_secret: secret-from-other\n"

	tests := []struct {
		name     string
		args     []string
		env      map[string]string
		file     string
		wantAuth bool // want the auth help error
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
		{name: "profile without credentials", args: []string{"leaf", "--profile", "nosuch"}, file: creds, wantAuth: true},
		{name: "version without credentials", args: []string{"version"}},
		{name: "completion without credentials", args: []string{"completion", "zsh"}},
		{name: "help without credentials", args: []string{"help"}},
		{name: "subcommand help without credentials", args: []string{"alerts", "--help"}},
		{name: "flag value completion without credentials", args: []string{"__complete", "alerts", "list", "--product", ""}},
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

			err := runHook(t, tt.args...)
			gotAuth := err != nil && err.Error() == authHelp()
			if gotAuth != tt.wantAuth {
				t.Fatalf("Execute(%v) error = %v, want auth help: %v", tt.args, err, tt.wantAuth)
			}
			if !tt.wantAuth && err != nil {
				t.Fatalf("Execute(%v) error = %v, want nil", tt.args, err)
			}
		})
	}
}

// TestPersistentPreRunConfig checks the Config that commands get after the
// pre-run hook, for the settings that pick the API host: flag, then env, then
// the active profile in the config file.
func TestPersistentPreRunConfig(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	const file = "default:\n  client_id: id\n  client_secret: secret\n  base_url: https://file.example\n" +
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

// TestUsageOnlyForUsageErrors checks that a runtime error prints only the
// error, and that a flag or argument mistake still prints the usage text.
func TestUsageOnlyForUsageErrors(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	tests := []struct {
		name      string
		args      []string
		wantUsage bool
	}{
		{name: "auth error", args: []string{"leaf"}},
		{name: "error from the command", args: []string{"leaf", "--fail"}},
		{name: "unknown flag", args: []string{"leaf", "--nope"}, wantUsage: true},
		{name: "too many arguments", args: []string{"leaf", "extra"}, wantUsage: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateEnv(t)
			viper.Reset()
			config.ConfigFile = ""
			t.Cleanup(func() {
				viper.Reset()
				config.ConfigFile = ""
			})
			if tt.name == "error from the command" {
				t.Setenv("FALCON_CLIENT_ID", "id")
				t.Setenv("FALCON_CLIENT_SECRET", "secret")
			}

			f := factory.New("test")
			var stderr bytes.Buffer
			f.IOStreams.Out = io.Discard
			f.IOStreams.ErrOut = &stderr
			rootCmd := root.NewCmdRoot(f, "test")
			// Cobra prints the usage text with OutOrStderr, so capture both.
			rootCmd.SetOut(&stderr)
			rootCmd.SetErr(&stderr)
			rootCmd.PersistentPreRunE = persistentPreRun(f)

			var fail bool
			leaf := &cobra.Command{
				Use:  "leaf",
				Args: cobra.NoArgs,
				RunE: func(*cobra.Command, []string) error {
					if fail {
						return errors.New("the API said no")
					}
					return nil
				},
			}
			leaf.Flags().BoolVar(&fail, "fail", false, "")
			rootCmd.AddCommand(leaf)
			rootCmd.SetArgs(tt.args)

			if err := rootCmd.Execute(); err == nil {
				t.Fatalf("Execute(%v) error = nil, want an error", tt.args)
			}
			if got := strings.Contains(stderr.String(), "Usage:"); got != tt.wantUsage {
				t.Errorf("stderr has usage = %v, want %v; stderr:\n%s", got, tt.wantUsage, stderr.String())
			}
			if n := strings.Count(stderr.String(), "Error:"); n != 1 {
				t.Errorf("stderr has %d Error: lines, want 1; stderr:\n%s", n, stderr.String())
			}
		})
	}
}
