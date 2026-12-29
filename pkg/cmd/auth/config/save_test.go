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

package config

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func TestSaveSettings(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		file     string // file name; "" means config.yaml
		existing string // "" means no file
		section  string
		settings []setting
		want     string
		wantErr  string
	}{
		{
			name: "new file", section: "falcon",
			settings: []setting{{"client_id", "id"}, {"client_secret", "secret"}},
			want:     "falcon:\n  client_id: id\n  client_secret: secret\n",
		},
		{
			name:     "keeps other sections, keys and comments",
			existing: "# my config\nfalcon:\n  client_id: old # rotated\n  store: local\n  default_profile: eu\neu:\n  cloud: eu-1\n",
			section:  "falcon", settings: []setting{{"client_id", "new"}},
			want: "# my config\nfalcon:\n  client_id: new # rotated\n  store: local\n  default_profile: eu\neu:\n  cloud: eu-1\n",
		},
		{
			name: "adds a profile", existing: "falcon:\n  client_id: id\n", section: "eu",
			settings: []setting{{"cloud", "eu-1"}}, want: "falcon:\n  client_id: id\neu:\n  cloud: eu-1\n",
		},
		{
			name: "blank value removes the key", existing: "eu:\n  cloud: eu-1\n  cid: abc\n", section: "eu",
			settings: []setting{{"cloud", ""}}, want: "eu:\n  cid: abc\n",
		},
		{
			name: "empty profile block", existing: "eu:\n", section: "eu",
			settings: []setting{{"cloud", "eu-1"}}, want: "eu:\n  cloud: eu-1\n",
		},
		{
			name: "section name in any case", existing: "EU:\n  cloud: eu-1\n", section: "eu",
			settings: []setting{{"cloud", "us-2"}}, want: "EU:\n  cloud: us-2\n",
		},
		{
			name: "number-like value stays a string", section: "falcon",
			settings: []setting{{"cid", "12345"}}, want: "falcon:\n  cid: \"12345\"\n",
		},
		{
			name: "broken file is left alone", existing: "falcon: [\n", section: "falcon",
			settings: []setting{{"cloud", "us-1"}}, wantErr: "parsing",
		},
		{
			name: "section that isn't a map", existing: "eu: eu-1\n", section: "eu",
			settings: []setting{{"cloud", "us-1"}}, wantErr: `"eu" is not a section`,
		},
		{
			name: "top level that isn't a map", existing: "- a\n", section: "falcon",
			settings: []setting{{"cloud", "us-1"}}, wantErr: "not a map of sections",
		},
		{
			name: "unsupported extension is left alone", file: "config.hcl",
			existing: "falcon {}\n", section: "falcon",
			settings: []setting{{"cloud", "us-1"}}, wantErr: `unsupported config format "hcl"`,
		},
		{
			name: "file without an extension is YAML", file: "config",
			existing: "falcon:\n  client_id: id\n", section: "falcon",
			settings: []setting{{"cloud", "us-1"}}, want: "falcon:\n  client_id: id\n  cloud: us-1\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			name := tt.file
			if name == "" {
				name = "config.yaml"
			}
			path := filepath.Join(t.TempDir(), ".falcon", name)
			if tt.existing != "" {
				writeConfig(t, path, tt.existing)
			}

			err := saveSettings(path, tt.section, tt.settings)
			got := readConfig(t, path)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("saveSettings() error = %v, want it to contain %q", err, tt.wantErr)
				}
				if got != tt.existing {
					t.Errorf("file changed to %q, want it left as %q", got, tt.existing)
				}
				return
			}
			if err != nil {
				t.Fatalf("saveSettings() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("file =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestSaveSettingsFileModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix file modes")
	}
	t.Parallel()
	dir := filepath.Join(t.TempDir(), ".falcon")
	path := filepath.Join(dir, "config.yaml")

	save := func() {
		t.Helper()
		if err := saveSettings(path, "falcon", []setting{{"client_id", "id"}}); err != nil {
			t.Fatal(err)
		}
	}
	wantMode := func(p string, want fs.FileMode) {
		t.Helper()
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %o, want %o", p, got, want)
		}
	}

	save()
	wantMode(dir, 0o700)
	wantMode(path, 0o600)

	// An existing file that others can read is tightened to 0600.
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // the test loosens the mode on purpose
		t.Fatal(err)
	}
	save()
	wantMode(path, 0o600)
}

func TestSaveSettingsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need extra privileges on Windows")
	}
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "real.yaml")
	link := filepath.Join(dir, "config.yaml")
	writeConfig(t, target, "falcon:\n  client_id: old\n")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if err := saveSettings(link, "falcon", []setting{{"client_id", "new"}}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("config.yaml is no longer a symlink (err %v)", err)
	}
	if got := readConfig(t, target); got != "falcon:\n  client_id: new\n" {
		t.Errorf("target = %q, want the new client_id", got)
	}
}

// TestConfigRunWithFlags runs auth config without a terminal, so only the
// flags answer the prompts.
func TestConfigRunWithFlags(t *testing.T) {
	tests := []struct {
		name     string
		selector string
		args     []string
		env      map[string]string
		existing map[string]string // files in ~/.falcon before the run
		file     string            // file to check; "" means config.yaml
		want     string
		wantErr  string
	}{
		{
			name: "flags save the global settings", args: []string{"--client-id", "id", "--client-secret", "secret"},
			want: "falcon:\n  client_id: id\n  client_secret: secret\n",
		},
		{name: "profile argument", selector: "eu", args: []string{"--cloud", "eu-1"}, want: "eu:\n  cloud: eu-1\n"},
		{name: "profile argument falcon", selector: "falcon", args: []string{"--cloud", "us-1"}, want: "falcon:\n  cloud: us-1\n"},
		{
			name: "env vars are not saved", args: []string{"--cloud", "us-2"},
			env:  map[string]string{"FALCON_CLIENT_ID": "env-id", "FALCON_CLIENT_SECRET": "env-secret"},
			want: "falcon:\n  cloud: us-2\n",
		},
		{name: "no flags and no terminal", wantErr: "Interactive mode is disabled"},
		{name: "unknown cloud", args: []string{"--cloud", "mars-1"}, wantErr: "unrecognized CrowdStrike Falcon Cloud"},
		{name: "any cloud gofalcon knows", args: []string{"--cloud", "us-gov-2"}, want: "falcon:\n  cloud: us-gov-2\n"},
		{
			name: "new JSON file", args: []string{"--cloud", "us-1", "--config-format", "json"},
			file: "config.json", want: "{\n  \"falcon\": {\n    \"cloud\": \"us-1\"\n  }\n}",
		},
		{
			name: "new TOML file", args: []string{"--cloud", "us-1", "--config-format", "toml"},
			file: "config.toml", want: "[falcon]\ncloud = 'us-1'\n",
		},
		{
			name: "new INI file", args: []string{"--cloud", "us-1", "--config-format", "INI"},
			file: "config.ini", want: "[falcon]\ncloud=us-1\n",
		},
		{name: "yml means yaml", args: []string{"--cloud", "us-1", "--config-format", "yml"}, want: "falcon:\n  cloud: us-1\n"},
		{name: "unknown format", args: []string{"--cloud", "us-1", "--config-format", "hcl"}, wantErr: `--config-format "hcl": use one of`},
		{
			name: "existing file keeps its format", args: []string{"--cloud", "eu-1"},
			existing: map[string]string{"config.toml": "[falcon]\nclient_id = 'id'\n"},
			file:     "config.toml", want: "[falcon]\nclient_id = 'id'\ncloud = 'eu-1'\n",
		},
		{
			name: "format that matches the existing file", args: []string{"--cloud", "eu-1", "--config-format", "toml"},
			existing: map[string]string{"config.toml": "[falcon]\nclient_id = 'id'\n"},
			file:     "config.toml", want: "[falcon]\nclient_id = 'id'\ncloud = 'eu-1'\n",
		},
		{
			name: "format that doesn't match the existing file", args: []string{"--cloud", "eu-1", "--config-format", "json"},
			existing: map[string]string{"config.yaml": "falcon:\n  client_id: id\n"},
			wantErr:  "--config-format json doesn't match the config file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("FALCON_CONFIG", "")
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			viper.Reset()
			config.ConfigFile = ""
			t.Cleanup(func() { viper.Reset(); config.ConfigFile = "" })

			dir := filepath.Join(home, ".falcon")
			for name, content := range tt.existing {
				writeConfig(t, filepath.Join(dir, name), content)
				// initConfig would have found this file.
				config.ConfigFile = filepath.Join(dir, name)
			}

			var errOut bytes.Buffer
			opts := &Options{
				// stdin isn't an *os.File, so CanPrompt is false.
				IO:       &iostreams.IOStreams{In: io.NopCloser(strings.NewReader("")), Out: io.Discard, ErrOut: &errOut},
				Selector: tt.selector,
			}
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			for _, f := range fields {
				flags.String(f.flag, "", "")
			}
			flags.StringVar(&opts.ConfigFormat, "config-format", "yaml", "")
			if err := flags.Parse(tt.args); err != nil {
				t.Fatal(err)
			}

			err := configRun(flags, opts)
			file := tt.file
			if file == "" {
				file = "config.yaml"
			}
			path := filepath.Join(dir, file)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("configRun() error = %v, want it to contain %q", err, tt.wantErr)
				}
				for name, content := range tt.existing {
					if got := readConfig(t, filepath.Join(dir, name)); got != content {
						t.Errorf("%s changed to %q after an error", name, got)
					}
				}
				if entries, _ := os.ReadDir(dir); len(entries) != len(tt.existing) {
					t.Errorf("a config file was written after an error: %v", entries)
				}
				return
			}
			if err != nil {
				t.Fatalf("configRun() error = %v", err)
			}
			if got := readConfig(t, path); got != tt.want {
				t.Errorf("file =\n%s\nwant\n%s", got, tt.want)
			}
			if out := errOut.String(); !strings.Contains(out, "Saved ") || strings.Contains(out, "secret") {
				t.Errorf("stderr = %q, want the saved message without the secret", out)
			}
		})
	}
}

func writeConfig(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// readConfig returns the file's content, or "" when it doesn't exist.
func readConfig(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test temp path
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestSaveSettingsFormats saves into a file of each format that already has
// another section, and checks that viper reads both sections back.
func TestSaveSettingsFormats(t *testing.T) {
	t.Parallel()
	existing := map[string]string{
		"config.yaml": "falcon:\n  client_id: id\n",
		"config.json": `{"falcon": {"client_id": "id"}}`,
		"config.toml": "[falcon]\nclient_id = 'id'\n",
		"config.ini":  "[falcon]\nclient_id = id\n",
	}
	for name, content := range existing {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), name)
			writeConfig(t, path, content)

			// Set a new profile, and remove a key from falcon by leaving it blank.
			if err := saveSettings(path, "EU", []setting{{"cloud", "eu-1"}, {"cid", "12345"}}); err != nil {
				t.Fatal(err)
			}
			if err := saveSettings(path, "falcon", []setting{{"client_secret", "secret"}, {"client_id", ""}}); err != nil {
				t.Fatal(err)
			}

			codecs, err := config.Codecs()
			if err != nil {
				t.Fatal(err)
			}
			v := viper.NewWithOptions(viper.WithCodecRegistry(codecs))
			v.SetConfigFile(path)
			if err := v.ReadInConfig(); err != nil {
				t.Fatalf("reading the saved file: %v\n%s", err, readConfig(t, path))
			}
			got := map[string]string{
				"falcon.client_id":     v.GetString("falcon.client_id"),
				"falcon.client_secret": v.GetString("falcon.client_secret"),
				"eu.cloud":             v.GetString("eu.cloud"),
				"eu.cid":               v.GetString("eu.cid"),
			}
			want := map[string]string{
				"falcon.client_id": "", "falcon.client_secret": "secret", "eu.cloud": "eu-1", "eu.cid": "12345",
			}
			for k := range want {
				if got[k] != want[k] {
					t.Errorf("%s = %q, want %q; file:\n%s", k, got[k], want[k], readConfig(t, path))
				}
			}
		})
	}
}

func TestSaveSettingsBrokenFile(t *testing.T) {
	t.Parallel()
	broken := map[string]string{
		"config.yaml": "falcon: [\n",
		"config.json": `{"falcon": `,
		"config.toml": "[falcon\n",
		"config.ini":  "[falcon\nclient_id = id\n",
	}
	for name, content := range broken {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), name)
			writeConfig(t, path, content)
			err := saveSettings(path, "falcon", []setting{{"cloud", "us-1"}})
			if err == nil || !strings.Contains(err.Error(), "parsing") {
				t.Fatalf("saveSettings() error = %v, want a parsing error", err)
			}
			if got := readConfig(t, path); got != content {
				t.Errorf("file changed to %q, want it left as %q", got, content)
			}
		})
	}
}
