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
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/docs"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestAgentsTopic checks that falcon help agents prints the guide exactly as
// docs/guides/agents.md has it, on stdout, and that the root help points to
// it.
func TestAgentsTopic(t *testing.T) {
	for _, args := range [][]string{{"help", "agents"}, {"agents"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			cmd := NewCmdRoot(factory.New("test"), "test")
			var stdout, stderr bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs(args)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("falcon %s: %v", strings.Join(args, " "), err)
			}
			if stdout.String() != docs.Agents {
				t.Errorf("stdout is not the guide:\n%s", stdout.String())
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
		})
	}

	cmd := NewCmdRoot(factory.New("test"), "test")
	if !strings.Contains(cmd.Long, "falcon help agents") {
		t.Errorf("root help doesn't point to falcon help agents:\n%s", cmd.Long)
	}
}

// guideFlagRe matches a long flag in the guide, such as `--limit`.
var guideFlagRe = regexp.MustCompile(`--[a-z][a-z-]*[a-z]`)

// TestAgentsGuideFlags checks that every flag the guide names exists on some
// command, so the guide can't keep telling agents to use a flag that was
// renamed or removed.
func TestAgentsGuideFlags(t *testing.T) {
	flags := map[string]bool{}
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		c.Flags().VisitAll(func(f *pflag.Flag) { flags[f.Name] = true })
		c.PersistentFlags().VisitAll(func(f *pflag.Flag) { flags[f.Name] = true })
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(NewCmdRoot(factory.New("test"), "test"))

	names := guideFlagRe.FindAllString(docs.Agents, -1)
	if len(names) < 10 {
		t.Fatalf("found %d flags in the guide, want the ones it names: %v", len(names), names)
	}
	for _, name := range names {
		if !flags[strings.TrimPrefix(name, "--")] {
			t.Errorf("the guide names %s, but no command has that flag", name)
		}
	}
}
