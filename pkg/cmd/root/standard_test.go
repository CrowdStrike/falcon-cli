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
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// This file checks the rules of docs/development/command-standard.md that a
// test can see from the command tree. Each rule is a function that returns
// what is wrong with a command, or "" when the command follows it.

// verbs are the leaf command names the standard allows for a command that
// calls the API.
var verbs = []string{"list", "get", "create", "update", "delete", "aggregate", "search"}

// actionVerbs are the API's own verbs, for actions the verbs above can't say.
// Each is a write command (see writeVerbs).
var actionVerbs = map[string]string{
	"contain":   "hosts: network containment (PerformActionV2)",
	"uncontain": "hosts: lift network containment (PerformActionV2)",
	"grant":     "users roles: UserRolesActionV1 grant",
	"revoke":    "users roles: UserRolesActionV1 revoke",
	"run":       "rtr: run an RTR command",
}

var (
	listFlags  = []string{"output", "columns", "no-headers", "no-truncate", "max-col-width", "grep", "sort-by"}
	tableFlags = []string{"columns", "no-headers", "no-truncate", "max-col-width"}
)

// rules are the checks, by name. The names are the keys of
// standardExceptions.
var rules = map[string]func(c *cobra.Command) string{
	// A command that calls the API is named with a verb.
	"verb": func(c *cobra.Command) string {
		if len(declaredScopes(c)) == 0 {
			return "" // auth, version: no API resource
		}
		if _, ok := actionVerbs[c.Name()]; ok || slices.Contains(verbs, c.Name()) {
			return ""
		}
		return fmt.Sprintf("%q is not a verb; use one of %s, or add an API action verb to actionVerbs", c.Name(), strings.Join(verbs, ", "))
	},
	// Every runnable command validates its arguments.
	"args": func(c *cobra.Command) string {
		if c.Args == nil {
			return "Args is not set; use cobra.NoArgs for a command that takes none"
		}
		return ""
	},
	// The usage line is the verb and the arguments, with no flags.
	"use": func(c *cobra.Command) string {
		if strings.Contains(c.Use, "--") {
			return fmt.Sprintf("Use %q lists flags; help prints them", c.Use)
		}
		return ""
	},
	// The target record's ID is positional, not --id or --ids.
	"id-flag": func(c *cobra.Command) string {
		for _, name := range []string{"id", "ids"} {
			if c.LocalFlags().Lookup(name) != nil {
				return fmt.Sprintf("has --%s; take the IDs as arguments with cmdutil.ReadIDs", name)
			}
		}
		return ""
	},
	// A command whose arguments are the IDs of the records it acts on reads
	// them from stdin with "-" too, and its usage line says so. That is a
	// command whose first argument repeats; users roles grant, whose
	// arguments are a user and role IDs, is not one.
	"stdin": func(c *cobra.Command) string {
		args := strings.Fields(c.Use)[1:]
		if len(args) > 0 && strings.HasSuffix(strings.Trim(args[0], "[]"), "...") && !strings.HasSuffix(strings.TrimSuffix(c.Use, "]"), " | -") {
			return fmt.Sprintf("Use %q takes repeated IDs but doesn't end with \" | -\"; read them with cmdutil.ReadIDs", c.Use)
		}
		return ""
	},
	// Every list command has the output, table and client-side filter flags.
	"list-flags": func(c *cobra.Command) string {
		if c.Name() != "list" {
			return ""
		}
		return missingFlags(c, listFlags)
	},
	// A get command prints records, so it has the table flags.
	"get-flags": func(c *cobra.Command) string {
		if c.Name() != "get" || c.LocalFlags().Lookup("output") == nil {
			return ""
		}
		return missingFlags(c, tableFlags)
	},
	// The record's ID is the last table column.
	"id-last": func(c *cobra.Command) string {
		cols := c.Annotations[cmdutil.AnnotationColumns]
		if cols == "" {
			return ""
		}
		names := strings.Split(cols, ",")
		last := names[len(names)-1]
		id := c.Annotations[cmdutil.AnnotationIDColumn]
		switch {
		case id == "":
			return "the table has no ID; set TableDefinition.ID to the header of the record's ID column"
		case id != last:
			return fmt.Sprintf("the ID column %s is not last (the last is %s); put the record's ID last", id, last)
		case !cmdutil.IsIDColumn(id):
			return fmt.Sprintf("the ID column %s is not named as an ID; use the API field name, such as DEVICE_ID", id)
		}
		return ""
	},
	// A command with more columns than --columns help lists names them in
	// its Long text, with cmdutil.ColumnsHelp.
	"columns-help": func(c *cobra.Command) string {
		cols := c.Annotations[cmdutil.AnnotationColumns]
		if cols == "" || len(strings.Split(cols, ",")) <= cmdutil.MaxColumnsInHelp {
			return ""
		}
		if !strings.Contains(c.Long, "\nColumns (for --columns and --sort-by):\n") {
			return fmt.Sprintf("has more than %d columns; list them in Long with cmdutil.ColumnsHelp", cmdutil.MaxColumnsInHelp)
		}
		for _, col := range strings.Split(cols, ",") {
			if !strings.Contains(c.Long, strings.ToLower(col)) {
				return fmt.Sprintf("Long doesn't name the column %s", strings.ToLower(col))
			}
		}
		return ""
	},
	// Help has a description and examples.
	"long": func(c *cobra.Command) string {
		if strings.TrimSpace(c.Long) == "" {
			return "Long is empty; say what the command returns, with templates.LongDesc"
		}
		return ""
	},
	"example": func(c *cobra.Command) string {
		if strings.TrimSpace(c.Example) == "" {
			return "Example is empty; add at least one, with templates.Examples"
		}
		return ""
	},
	// Short is a sentence-case phrase with no full stop.
	"short": func(c *cobra.Command) string {
		s := c.Short
		if s == "" || s != strings.TrimSpace(s) || strings.HasSuffix(s, ".") || strings.ToUpper(s[:1]) != s[:1] {
			return fmt.Sprintf("Short %q: start with a capital letter, no full stop", s)
		}
		return ""
	},
	// A flag that takes one of a fixed set of values lists them at the end of
	// its help, "...: a, b or c", and the shell completes them.
	"choice": func(c *cobra.Command) string {
		var bad []string
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			if _, ok := c.GetFlagCompletionFunc(f.Name); ok {
				return
			}
			if valueList.MatchString(f.Usage) || oldValueList.MatchString(f.Usage) {
				bad = append(bad, "--"+f.Name)
			}
		})
		if len(bad) > 0 {
			return fmt.Sprintf("%s: help lists values but the shell can't complete them; use cmdutil.StringChoiceVar", strings.Join(bad, ", "))
		}
		return ""
	},
	// Cobra marks required flags, so their help doesn't say "(required)".
	"required-text": func(c *cobra.Command) string {
		var bad []string
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			if strings.Contains(f.Usage, "(required)") {
				bad = append(bad, "--"+f.Name)
			}
		})
		if len(bad) > 0 {
			return fmt.Sprintf("%s: help says (required); use cmd.MarkFlagRequired", strings.Join(bad, ", "))
		}
		return ""
	},
}

var (
	// valueList matches help that ends with a list of values, as
	// cmdutil.ChoiceFlagHelp writes it.
	valueList = regexp.MustCompile(`: [a-z0-9_"-]+(, [a-z0-9_"-]+)* or [a-z0-9_"-]+$`)
	// oldValueList matches the older "(a, b, c)" form.
	oldValueList = regexp.MustCompile(`\(([A-Za-z0-9_-]+, )+[A-Za-z0-9_-]+\)`)
)

func missingFlags(c *cobra.Command, want []string) string {
	var missing []string
	for _, name := range want {
		if c.LocalFlags().Lookup(name) == nil {
			missing = append(missing, "--"+name)
		}
	}
	if len(missing) > 0 {
		return "missing " + strings.Join(missing, ", ")
	}
	return ""
}

// standardExceptions lists the commands that don't follow a rule yet, by
// command path, with the rules they break. It is the work left to bring the
// commands to the standard: each change that fixes a command removes it
// here, and the test fails while a command is listed for a rule it follows.
// Don't add to it: a new command follows every rule.
var standardExceptions = map[string][]string{
	"falcon alerts aggregate":                {"required-text", "use"},
	"falcon cloud-compliance frameworks":     {"id-flag", "verb"},
	"falcon cloud-compliance rules":          {"id-flag", "verb"},
	"falcon cloud-groups create":             {"args"},
	"falcon cloud-groups values":             {"args", "choice", "verb"},
	"falcon cloud-policies overrides create": {"args", "choice", "long", "required-text"},
	"falcon cloud-policies rules create":     {"args", "required-text"},
	"falcon cloud-registration aws create":   {"args", "required-text"},
	"falcon cloud-registration azure create": {"args", "required-text"},
	"falcon cloud-registration gcp create":   {"args", "required-text"},
	"falcon cloud-registration oci create":   {"args", "required-text"},
	"falcon hosts list":                      {"args"},
	"falcon kubernetes clusters":             {"verb"},
	"falcon kubernetes containers":           {"verb"},
	"falcon kubernetes detections":           {"verb"},
	"falcon kubernetes images":               {"verb"},
	"falcon suppression create":              {"args"},
	"falcon version":                         {"args"},
}

// TestCommandStandard checks every runnable command against the rules, and
// that standardExceptions lists exactly the rules each command breaks.
func TestCommandStandard(t *testing.T) {
	root := NewCmdRoot(factory.New("test"), "test")
	all := leaves(root)
	if len(all) < 50 {
		t.Fatalf("found %d commands, want the whole tree", len(all))
	}
	names := make([]string, 0, len(rules))
	for name := range rules {
		names = append(names, name)
	}
	sort.Strings(names)

	seen := map[string]bool{}
	for _, c := range all {
		path := c.CommandPath()
		if strings.HasPrefix(path, "falcon completion") || strings.HasPrefix(path, "falcon help") {
			continue
		}
		seen[path] = true
		t.Run(path, func(t *testing.T) {
			excepted := standardExceptions[path]
			for _, name := range names {
				problem := rules[name](c)
				listed := slices.Contains(excepted, name)
				switch {
				case problem != "" && !listed:
					t.Errorf("%s: %s (see docs/development/command-standard.md)", name, problem)
				case problem == "" && listed:
					t.Errorf("%s: the command follows this rule now; remove it from standardExceptions", name)
				}
			}
			for _, name := range excepted {
				if _, ok := rules[name]; !ok {
					t.Errorf("standardExceptions names rule %q, which doesn't exist", name)
				}
			}
		})
	}
	for path := range standardExceptions {
		if !seen[path] {
			t.Errorf("standardExceptions lists %s, which doesn't exist", path)
		}
	}
}

// TestGroupsRejectUnknownSubcommands checks that every command with
// subcommands is a group that MakeGroupsStrict set up: an unknown word after
// it is a usage error, so the exit status is 1, and the group alone prints
// its help.
func TestGroupsRejectUnknownSubcommands(t *testing.T) {
	root := NewCmdRoot(factory.New("test"), "test")
	var check func(c *cobra.Command)
	n := 0
	check = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			if sub.HasSubCommands() {
				n++
				t.Run(sub.CommandPath(), func(t *testing.T) {
					if !cmdutil.IsGroup(sub) {
						t.Fatalf("has subcommands but is not a group; register it under the root, which calls cmdutil.MakeGroupsStrict")
					}
					err := sub.Args(sub, []string{"bogus"})
					var flagErr *cmdutil.FlagError
					if !errors.As(err, &flagErr) || !strings.Contains(err.Error(), `unknown command "bogus" for "`+sub.CommandPath()+`"`) {
						t.Errorf("Args(bogus) = %v, want a FlagError for the unknown command", err)
					}
					if err := sub.Args(sub, nil); err != nil {
						t.Errorf("Args() = %v, want nil: the group alone prints its help", err)
					}
				})
			}
			check(sub)
		}
	}
	check(root)
	if n < 20 {
		t.Fatalf("found %d command groups, want the whole tree", n)
	}
}
