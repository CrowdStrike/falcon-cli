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
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/utils"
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

// scopeRe matches a scope as cmdutil.AnnotationScopes expects it: the console
// name, the access level, and optionally the flags that need it.
var scopeRe = regexp.MustCompile(`^[A-Z][^:]+: (Read|Write)( \(with(out)? --[a-z-]+[^)]*\))?$`)

// conditionRe matches the "(with --flag)" or "(without --flag)" suffix of a
// scope that only some flags need.
var conditionRe = regexp.MustCompile(` \(with(out)? --[^)]*\)$`)

// groupScopes returns the scopes a command group must declare: every scope its
// runnable subcommands need, at any depth. A scope with a flag condition is
// left out when a subcommand needs the same scope outright. They are sorted
// by scope name, Read before Write, the unconditional one first.
func groupScopes(group *cobra.Command) []string {
	var all []string
	for _, c := range leaves(group) {
		for _, s := range scopes(c) {
			if !slices.Contains(all, s) {
				all = append(all, s)
			}
		}
	}
	var out []string
	for _, s := range all {
		if base := conditionRe.ReplaceAllString(s, ""); base == s || !slices.Contains(all, base) {
			out = append(out, s)
		}
	}
	key := func(s string) string {
		base := conditionRe.ReplaceAllString(s, "")
		name, level, _ := strings.Cut(base, ": ")
		cond := "0"
		if base != s {
			cond = "1"
		}
		return strings.ToLower(name) + "\x00" + level + "\x00" + cond + s
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(key(a), key(b)) })
	return out
}

// groups returns every command under cmd that has subcommands.
func groups(cmd *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, c := range cmd.Commands() {
		if c.HasSubCommands() {
			out = append(out, c)
			out = append(out, groups(c)...)
		}
	}
	return out
}

// TestGroupScopes checks that every command group declares the scopes of the
// commands under it, so that its help says what the whole group needs.
func TestGroupScopes(t *testing.T) {
	root := NewCmdRoot(factory.New("test"), "test")
	all := groups(root)
	if len(all) < 20 {
		t.Fatalf("found %d command groups, want the whole tree", len(all))
	}
	for _, g := range all {
		t.Run(g.CommandPath(), func(t *testing.T) {
			want := groupScopes(g)
			if got := scopes(g); !slices.Equal(got, want) {
				t.Errorf("group scopes = %q, want %q; set cmdutil.AnnotationScopes in the group's cobra.Command to the scopes of its commands, one per line", got, want)
			}
		})
	}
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
// command follows: the short-flag policy, API scopes, and the write-command
// rules.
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

			// A command that needs credentials calls the API, so its help and
			// the command reference must say which scopes it needs.
			declared := scopes(c)
			if hasScopes := len(declared) > 0; utils.IsAuthCheckEnabled(c) != hasScopes {
				if hasScopes {
					t.Error("command needs no credentials but declares API scopes")
				} else {
					t.Error("command calls the API but declares no scopes; set cmdutil.AnnotationScopes in the Annotations of its cobra.Command")
				}
			}
			for _, s := range declared {
				if !scopeRe.MatchString(s) {
					t.Errorf("scope %q is not \"<console name>: Read|Write\" with an optional \"(with --flag ...)\" or \"(without --flag)\"", s)
				}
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
