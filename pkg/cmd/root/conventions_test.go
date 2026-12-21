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
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// writeVerbs are the leaf command names that change tenant state. Every
// command with one of these names must be a write command (see
// cmdutil.AddWriteFlags), so a new create or delete can't skip the prompt.
var writeVerbs = []string{"create", "update", "delete", "contain", "uncontain", "run", "grant", "revoke"}

// shortFlags are the only one-letter flags a subcommand may define. The root
// command's global flags (-f, -u, -s, -m, -r, -p) are fixed separately.
var shortFlags = map[string]string{
	"o": "output",
	"y": "yes",
	"h": "help",
}

// leaves returns every runnable command under cmd.
func leaves(cmd *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, c := range cmd.Commands() {
		if c.Runnable() {
			out = append(out, c)
		}
		out = append(out, leaves(c)...)
	}
	return out
}

// TestConventions walks the whole command tree and checks the rules every
// command follows: the short-flag policy, and the write-command rules.
func TestConventions(t *testing.T) {
	root := NewCmdRoot(factory.New("test"), "test")
	all := leaves(root)
	if len(all) < 50 {
		t.Fatalf("found %d commands, want the whole tree", len(all))
	}

	for _, c := range all {
		path := c.CommandPath()
		if strings.HasPrefix(path, "falcon completion") || strings.HasPrefix(path, "falcon help") {
			continue
		}
		t.Run(path, func(t *testing.T) {
			c.LocalFlags().VisitAll(func(f *pflag.Flag) {
				if f.Shorthand == "" {
					return
				}
				if want, ok := shortFlags[f.Shorthand]; !ok || want != f.Name {
					t.Errorf("-%s is the short form of --%s; only -o (--output), -y (--yes) and -h (--help) are allowed", f.Shorthand, f.Name)
				}
			})
			if f := c.LocalFlags().Lookup("output"); f != nil && f.Shorthand != "o" {
				t.Errorf("--output has no -o short form; use cmdutil.AddOutputFlag")
			}

			isWrite := c.Annotations[cmdutil.AnnotationWrite] == "true"
			if slices.Contains(writeVerbs, c.Name()) && !isWrite {
				t.Errorf("%q changes tenant state but has no --yes/--dry-run; use cmdutil.AddWriteFlags", c.Name())
			}
			if !isWrite {
				return
			}
			if f := c.LocalFlags().Lookup("yes"); f == nil || f.Shorthand != "y" {
				t.Error("write command has no -y/--yes")
			}
			if c.LocalFlags().Lookup("dry-run") == nil {
				t.Error("write command has no --dry-run")
			}
		})
	}
}
