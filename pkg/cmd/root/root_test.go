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
	"errors"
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

// TestCommandTree pins the flat command layout: Cloud Security resources sit
// directly under the root, and the old fcs group is gone.
func TestCommandTree(t *testing.T) {
	cmd := NewCmdRoot(factory.New("test"), "test")

	paths := map[string]string{
		"cloud-assets list":                groupCloudSecurity,
		"cloud-compliance frameworks list": groupCloudSecurity,
		"cloud-groups list":                groupCloudSecurity,
		"cloud-policies rules list":        groupCloudSecurity,
		"cloud-registration aws list":      groupCloudSecurity,
		"container-vulnerabilities list":   groupCloudSecurity,
		"iac list":                         groupCloudSecurity,
		"image-assessment list":            groupCloudSecurity,
		"iom list":                         groupCloudSecurity,
		"kubernetes clusters list":         groupCloudSecurity,
		"risks list":                       groupCloudSecurity,
		"suppression list":                 groupCloudSecurity,
		"hosts list":                       groupPlatform,
		"maintenance-token get":            groupPlatform,
		"users list":                       groupPlatform,
		"auth config":                      "",
		"version":                          "",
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

// leaves returns every runnable command under cmd.
func leaves(cmd *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, c := range cmd.Commands() {
		if c.Runnable() && !cmdutil.IsGroup(c) {
			out = append(out, c)
		}
		out = append(out, leaves(c)...)
	}
	return out
}

// groups returns every command group under cmd: the commands that have
// subcommands and don't run on their own.
func groups(cmd *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, c := range cmd.Commands() {
		if cmdutil.IsGroup(c) {
			out = append(out, c)
		}
		out = append(out, groups(c)...)
	}
	return out
}

// declaredScopes returns the scopes in cmd's cmdutil.AnnotationScopes, or nil.
func declaredScopes(cmd *cobra.Command) []string {
	if s := cmd.Annotations[cmdutil.AnnotationScopes]; s != "" {
		return strings.Split(s, "\n")
	}
	return nil
}

// conditionRe matches the "(with --flag)" or "(without --flag)" suffix of a
// scope that only some flags need.
var conditionRe = regexp.MustCompile(` \(with(out)? --[^)]*\)$`)

// groupScopes returns the scopes a command group must declare, sorted: every
// scope the runnable commands under it need, at any depth, without a
// "(with --flag)" or "(without --flag)" scope that one of them needs outright.
func groupScopes(group *cobra.Command) []string {
	var all []string
	for _, c := range leaves(group) {
		for _, s := range declaredScopes(c) {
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
	slices.Sort(out)
	return out
}

// TestGroupScopes checks that every command group declares the scopes its
// commands need, so that its help says what the whole group needs. The order
// doesn't matter.
func TestGroupScopes(t *testing.T) {
	all := groups(NewCmdRoot(factory.New("test"), "test"))
	if len(all) < 20 {
		t.Fatalf("found %d command groups, want the whole tree", len(all))
	}
	for _, g := range all {
		if g.Annotations[cmdutil.AnnotationScopes] == "" && len(groupScopes(g)) == 0 {
			continue // a group whose commands don't call the API, such as auth
		}
		t.Run(g.CommandPath(), func(t *testing.T) {
			got := slices.Sorted(slices.Values(declaredScopes(g)))
			want := groupScopes(g)
			for _, s := range want {
				if !slices.Contains(got, s) {
					t.Errorf("group doesn't declare %q, which a command in it needs; add it to the group's cmdutil.Annotations", s)
				}
			}
			for _, s := range got {
				if !slices.Contains(want, s) {
					t.Errorf("group declares %q, which no command in it needs outright; remove it from the group's cmdutil.Annotations", s)
				}
			}
			if len(got) != len(slices.Compact(slices.Clone(got))) {
				t.Errorf("group declares a scope more than once: %q", got)
			}
		})
	}
}

// readOnlyWithWriteScope lists the commands that need a Write scope outright
// but only read, so they are not write commands. Each entry says why. Any
// other command that needs a Write scope must be a write command, so that
// read-only mode refuses it: a new command fails closed until it is either
// marked with cmdutil.AddWriteFlags or added here after review.
var readOnlyWithWriteScope = map[string]string{
	// RevealUninstallToken only returns the token; the API puts it under
	// Sensor update policies: Write.
	"falcon maintenance-token get": "reveals the token, changes nothing",
	// The RTR admin script and put-file library is read through the admin
	// Write scope: RTRListScripts and RTRGetScriptsV2, RTRListPutFiles and
	// RTRGetPutFilesV2.
	"falcon rtr scripts get":    "reads the script library",
	"falcon rtr scripts list":   "reads the script library",
	"falcon rtr put-files get":  "reads the put-file library",
	"falcon rtr put-files list": "reads the put-file library",
}

// readOnlyAllowed lists the write commands that read-only mode lets run with
// their default flags. Each entry says why; see cmdutil.ReadOnlyIf.
var readOnlyAllowed = map[string]string{
	"falcon rtr run": "the default --level read-only runs only read-only RTR commands",
}

// TestWriteScopeMeansWrite checks that every command that needs a Write scope
// outright, without a "(with --flag)" condition, is a write command, unless
// readOnlyWithWriteScope says why not.
func TestWriteScopeMeansWrite(t *testing.T) {
	root := NewCmdRoot(factory.New("test"), "test")
	seen := map[string]bool{}
	for _, c := range leaves(root) {
		path := c.CommandPath()
		needsWrite := slices.ContainsFunc(declaredScopes(c), func(s string) bool {
			return strings.HasSuffix(s, ": Write")
		})
		if !needsWrite {
			continue
		}
		isWrite := c.Annotations[cmdutil.AnnotationWrite] == "true"
		_, allowed := readOnlyWithWriteScope[path]
		seen[path] = true
		switch {
		case isWrite && allowed:
			t.Errorf("%s is a write command; remove it from readOnlyWithWriteScope", path)
		case !isWrite && !allowed:
			t.Errorf("%s needs a Write scope but is not a write command; use cmdutil.AddWriteFlags, "+
				"or, if it only reads, add it to readOnlyWithWriteScope with the reason", path)
		}
	}
	for path := range readOnlyWithWriteScope {
		if !seen[path] {
			t.Errorf("readOnlyWithWriteScope lists %s, which doesn't exist or needs no Write scope outright", path)
		}
	}
}

// TestReadOnlyModeTree checks what read-only mode does with every command at
// its default flags: it refuses each write command, except those in
// readOnlyAllowed, and lets every other command run.
func TestReadOnlyModeTree(t *testing.T) {
	root := NewCmdRoot(factory.New("test"), "test")
	seen := map[string]bool{}
	for _, c := range leaves(root) {
		path := c.CommandPath()
		isWrite := c.Annotations[cmdutil.AnnotationWrite] == "true"
		_, allowed := readOnlyAllowed[path]
		seen[path] = true
		err := cmdutil.CheckReadOnly(c)
		refused := errors.Is(err, cmdutil.ErrReadOnly)
		switch {
		case err != nil && !refused:
			t.Errorf("%s: CheckReadOnly() = %v, want nil or ErrReadOnly", path, err)
		case isWrite && !allowed && !refused:
			t.Errorf("%s is a write command, but read-only mode lets it run", path)
		case isWrite && allowed && refused:
			t.Errorf("%s is in readOnlyAllowed, but read-only mode refuses it: %v", path, err)
		case !isWrite && allowed:
			t.Errorf("%s is in readOnlyAllowed but is not a write command", path)
		case !isWrite && refused:
			t.Errorf("%s is not a write command, but read-only mode refuses it", path)
		}
	}
	for path := range readOnlyAllowed {
		if !seen[path] {
			t.Errorf("readOnlyAllowed lists %s, which doesn't exist", path)
		}
	}
}

// TestOnlyRootHasPersistentPreRun checks that no command but the root sets a
// persistent pre-run hook. Cobra runs only the nearest one, so a hook on a
// group would skip the root's, and with it read-only mode and the auth check.
func TestOnlyRootHasPersistentPreRun(t *testing.T) {
	root := NewCmdRoot(factory.New("test"), "test")
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, c := range cmd.Commands() {
			if c.PersistentPreRun != nil || c.PersistentPreRunE != nil {
				t.Errorf("%s sets a persistent pre-run hook, which would skip the root's (read-only mode, "+
					"the auth check); use PreRunE", c.CommandPath())
			}
			walk(c)
		}
	}
	walk(root)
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
			declared := declaredScopes(c)
			if hasScopes := len(declared) > 0; utils.IsAuthCheckEnabled(c) != hasScopes {
				if hasScopes {
					t.Error("command needs no credentials but declares API scopes")
				} else {
					t.Error("command calls the API but declares no scopes; set cmdutil.Annotations as the Annotations of its cobra.Command")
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
			// A read-only exemption names a flag of a write command.
			if spec, ok := c.Annotations[cmdutil.AnnotationReadOnlyIf]; ok {
				flag, _, _ := strings.Cut(spec, "=")
				if !isWrite {
					t.Errorf("%s is set on a command that is not a write command", cmdutil.AnnotationReadOnlyIf)
				}
				if c.LocalFlags().Lookup(flag) == nil {
					t.Errorf("%s names --%s, which the command doesn't have", cmdutil.AnnotationReadOnlyIf, flag)
				}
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
