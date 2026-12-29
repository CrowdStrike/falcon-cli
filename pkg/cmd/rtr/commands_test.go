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
	"slices"
	"strings"
	"testing"

	falconrtr "github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
)

func TestParseLevel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in      string
		want    level
		wantErr bool
	}{
		{in: "read-only", want: levelReadOnly},
		{in: "active-responder", want: levelActiveResponder},
		{in: "admin", want: levelAdmin},
		{in: " ADMIN ", want: levelAdmin},
		{in: "readonly", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			got, err := parseLevel(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseLevel(%q) = %v, want error", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseLevel(%q): %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("parseLevel(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseCommand(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		in        string
		wantBase  string
		wantCmd   string
		wantLevel level
		wantErr   string
	}{
		{name: "read-only", in: "ls C:\\Windows", wantBase: "ls", wantCmd: "ls C:\\Windows", wantLevel: levelReadOnly},
		{name: "trims and lowercases base", in: "  PS  ", wantBase: "ps", wantCmd: "PS", wantLevel: levelReadOnly},
		{name: "keeps argument spacing", in: "cat  'a  b'", wantBase: "cat", wantCmd: "cat  'a  b'", wantLevel: levelReadOnly},
		{name: "reg query is read-only", in: "reg query HKLM\\Software", wantBase: "reg", wantCmd: "reg query HKLM\\Software", wantLevel: levelReadOnly},
		{name: "reg set needs active responder", in: "reg set HKLM\\Software x", wantBase: "reg", wantCmd: "reg set HKLM\\Software x", wantLevel: levelActiveResponder},
		{name: "bare reg needs active responder", in: "reg", wantBase: "reg", wantCmd: "reg", wantLevel: levelActiveResponder},
		{name: "active responder", in: "kill 1234", wantBase: "kill", wantCmd: "kill 1234", wantLevel: levelActiveResponder},
		{name: "runscript cloud file", in: `runscript -CloudFile="Collect" -CommandLine=""`, wantBase: "runscript", wantCmd: `runscript -CloudFile="Collect" -CommandLine=""`, wantLevel: levelActiveResponder},
		{name: "runscript cloud file any case", in: `runscript -cloudfile=x`, wantBase: "runscript", wantCmd: `runscript -cloudfile=x`, wantLevel: levelActiveResponder},
		{name: "runscript raw needs admin", in: "runscript -Raw=```Get-Process```", wantBase: "runscript", wantCmd: "runscript -Raw=```Get-Process```", wantLevel: levelAdmin},
		{name: "admin", in: "put tool.exe", wantBase: "put", wantCmd: "put tool.exe", wantLevel: levelAdmin},
		{name: "empty", in: "   ", wantErr: "must not be empty"},
		{name: "unknown", in: "format c:", wantErr: "unknown RTR command"},
		{name: "get is not supported", in: "get C:\\file.txt", wantErr: "batch get-file workflow"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseCommand(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseCommand(%q) error = %v, want containing %q", tt.in, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCommand(%q): %v", tt.in, err)
			}
			if got.Base != tt.wantBase || got.CommandString != tt.wantCmd || got.MinLevel != tt.wantLevel {
				t.Errorf("parseCommand(%q) = %+v, want base=%q cmd=%q level=%v", tt.in, got, tt.wantBase, tt.wantCmd, tt.wantLevel)
			}
		})
	}
}

func TestCheckLevel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		minLevel level
		selected level
		wantErr  bool
	}{
		{name: "read-only at read-only", minLevel: levelReadOnly, selected: levelReadOnly},
		{name: "read-only at admin", minLevel: levelReadOnly, selected: levelAdmin},
		{name: "active responder at active responder", minLevel: levelActiveResponder, selected: levelActiveResponder},
		{name: "active responder at read-only", minLevel: levelActiveResponder, selected: levelReadOnly, wantErr: true},
		{name: "admin at active responder", minLevel: levelAdmin, selected: levelActiveResponder, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkLevel(rtrCommand{Base: "x", MinLevel: tt.minLevel}, tt.selected)
			if (err != nil) != tt.wantErr {
				t.Fatalf("checkLevel() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "--level "+tt.minLevel.String()) {
				t.Errorf("error %q does not name the required level", err)
			}
		})
	}
}

func TestCommandRulesAreConsistent(t *testing.T) {
	t.Parallel()
	for name, rule := range commandRules {
		if name != strings.ToLower(name) {
			t.Errorf("command %q must be lowercase", name)
		}
		if _, ok := unsupportedCommands[name]; ok {
			t.Errorf("command %q is both supported and unsupported", name)
		}
		if !slices.Contains(falconrtr.Levels, rule.min) {
			t.Errorf("command %q has unknown level %d", name, rule.min)
		}
	}
}

func TestCommandsHelpListsEveryLevel(t *testing.T) {
	t.Parallel()
	help := commandsHelp()
	for _, want := range []string{"read-only:", "active-responder:", "admin:", "reg query", "runscript -CloudFile"} {
		if !strings.Contains(help, want) {
			t.Errorf("commandsHelp() is missing %q:\n%s", want, help)
		}
	}
}
