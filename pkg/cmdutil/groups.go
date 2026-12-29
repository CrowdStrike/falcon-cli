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
package cmdutil

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// AnnotationGroup marks a command group: a command that only holds
// subcommands. MakeGroupsStrict sets it. Help output and the command
// reference treat a group as not runnable, and the auth check skips it.
const AnnotationGroup = "falcon-cli/group"

// MakeGroupsStrict makes every command group under root reject an unknown
// subcommand. Cobra prints the help of a group that has no RunE for any word
// after it, and exits 0, so a script that calls a removed command doesn't
// fail. A group now returns a usage error, with a suggestion, for a word
// that is not one of its subcommands, and still prints its help when called
// alone.
func MakeGroupsStrict(root *cobra.Command) {
	for _, c := range root.Commands() {
		if c.HasSubCommands() && !c.Runnable() {
			if c.Annotations == nil {
				c.Annotations = map[string]string{}
			}
			c.Annotations[AnnotationGroup] = "true"
			if c.SuggestionsMinimumDistance <= 0 {
				c.SuggestionsMinimumDistance = 2 // Cobra's default for the root
			}
			c.Args = unknownSubcommand
			c.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
		}
		MakeGroupsStrict(c)
	}
}

// IsGroup reports whether cmd is a command group (see MakeGroupsStrict).
func IsGroup(cmd *cobra.Command) bool {
	return cmd.Annotations[AnnotationGroup] == "true"
}

func unknownSubcommand(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	msg := fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath())
	if s := cmd.SuggestionsFor(args[0]); len(s) > 0 {
		msg += "\n\nDid you mean this?\n\t" + strings.Join(s, "\n\t")
	}
	return FlagErrorf("%s", msg)
}
