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

package root

import (
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/spf13/cobra"
)

// TestCommandTree pins the flat command layout: Cloud Security resources sit
// directly under the root, and the old fcs group is gone.
func TestCommandTree(t *testing.T) {
	cmd := NewCmdRoot(factory.New("test"), "test")

	paths := map[string]string{
		"cloud-assets list":              groupCloudSecurity,
		"cloud-compliance frameworks":    groupCloudSecurity,
		"cloud-groups list":              groupCloudSecurity,
		"cloud-policies rules list":      groupCloudSecurity,
		"cloud-registration aws list":    groupCloudSecurity,
		"container-vulnerabilities list": groupCloudSecurity,
		"iac list":                       groupCloudSecurity,
		"image-assessment list":          groupCloudSecurity,
		"iom list":                       groupCloudSecurity,
		"kubernetes clusters":            groupCloudSecurity,
		"risks list":                     groupCloudSecurity,
		"suppression list":               groupCloudSecurity,
		"hosts list":                     groupPlatform,
		"maintenance-token get":          groupPlatform,
		"users list":                     groupPlatform,
		"auth config":                    "",
		"version":                        "",
	}

	for path, wantGroup := range paths {
		t.Run(path, func(t *testing.T) {
			args := strings.Fields(path)
			found, rest, err := cmd.Find(args)
			if err != nil {
				t.Fatalf("Find(%q): %v", path, err)
			}
			if len(rest) != 0 || found.CommandPath() != "falcon "+path {
				t.Fatalf("Find(%q) resolved to %q (leftover %v)", path, found.CommandPath(), rest)
			}

			top := found
			for top.Parent() != cmd {
				top = top.Parent()
			}
			if top.GroupID != wantGroup {
				t.Errorf("%q is in help group %q, want %q", top.Name(), top.GroupID, wantGroup)
			}
		})
	}

	if found, _, err := cmd.Find([]string{"fcs", "iom", "list"}); err == nil && found != cmd {
		t.Errorf("fcs group still resolves to %q", found.CommandPath())
	}
}

// TestHelpBoolFlags guards the pflag pin in go.mod: pflag v1.1.0 prints
// every bool flag as --name[=true|false] in help. Bool flags should show
// just their name.
func TestHelpBoolFlags(t *testing.T) {
	cmd := NewCmdRoot(factory.New("test"), "test")
	usage := cmd.UsageString()

	if strings.Contains(usage, "[=true|false]") {
		t.Fatalf("help shows [=true|false] on bool flags; keep github.com/spf13/pflag below v1.1.0:\n%s", usage)
	}
	for _, line := range strings.Split(usage, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--verbose") {
			if !strings.HasPrefix(strings.TrimSpace(line), "--verbose ") {
				t.Errorf("verbose flag line = %q, want the bare flag name", line)
			}
			return
		}
	}
	t.Errorf("help has no --verbose line:\n%s", usage)
}

// TestHelpScopes checks that help lists the API scopes of a command, or of
// the commands in a group, after the examples, and has no scopes section for
// a command or group that doesn't call the API.
func TestHelpScopes(t *testing.T) {
	cmd := NewCmdRoot(factory.New("test"), "test")

	tests := []struct {
		path string
		want string // the section, or "" for none
	}{
		{
			path: "maintenance-token get",
			want: "\n\nRequired API scopes:\n  Sensor update policies: Write\n  Hosts: Read (with --filter)\n\nFlags:\n",
		},
		{path: "hosts list", want: "\n\nRequired API scopes:\n  Hosts: Read\n\nFlags:\n"},
		{path: "version"},
		{path: "hosts", want: "\n\nRequired API scopes:\n  Hosts: Read\n  Hosts: Write\n\nAvailable Commands:\n"},
		{path: "auth"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			found, _, err := cmd.Find(strings.Fields(tt.path))
			if err != nil {
				t.Fatalf("Find(%q): %v", tt.path, err)
			}
			usage := found.UsageString()
			if tt.want == "" {
				if strings.Contains(usage, "Required API scopes") {
					t.Errorf("help has a scopes section:\n%s", usage)
				}
				return
			}
			if !strings.Contains(usage, tt.want) {
				t.Errorf("help has no %q:\n%s", tt.want, usage)
			}
			if strings.Index(usage, "Examples:") > strings.Index(usage, "Required API scopes:") {
				t.Errorf("scopes come before the examples:\n%s", usage)
			}
		})
	}
}

// TestUsageTemplateMatchesCobra checks that usageTemplate is still cobra's
// default usage template plus scopesSection. When a cobra upgrade changes the
// default, copy the new one into usageTemplate and put scopesSection back
// after the examples.
func TestUsageTemplateMatchesCobra(t *testing.T) {
	want := (&cobra.Command{}).UsageTemplate()
	if got := strings.Replace(usageTemplate, scopesSection, "", 1); got != want {
		t.Errorf("usageTemplate without scopesSection differs from cobra's default usage template; update it from cobra:\n%s", want)
	}
	if strings.Count(usageTemplate, scopesSection) != 1 {
		t.Error("usageTemplate does not contain scopesSection exactly once")
	}
}
