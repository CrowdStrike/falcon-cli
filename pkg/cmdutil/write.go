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
	"io"
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// ErrAborted is returned when the user answers anything but yes at a
// confirmation prompt. It matches ErrCancel, so the CLI exits with its
// cancel code.
var ErrAborted = CancelErrorf("aborted: nothing was changed")

// WriteOptions holds the flags every write command has. A write command asks
// for confirmation before it changes anything; --yes skips the prompt, and
// --dry-run prints what would change and sends nothing.
type WriteOptions struct {
	Yes    bool
	DryRun bool
}

// AddWriteFlags adds -y/--yes and --dry-run to cmd and marks it as a write
// command.
func AddWriteFlags(cmd *cobra.Command, o *WriteOptions) {
	cmd.Flags().BoolVarP(&o.Yes, "yes", "y", false, "Skip the confirmation prompt")
	cmd.Flags().BoolVar(&o.DryRun, "dry-run", false, "Print what would change and change nothing")
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[AnnotationWrite] = "true"
}

// Plan describes the change a write command is about to make.
type Plan struct {
	// Action completes "Would ...", "<Action>?" and "refusing to ...", such
	// as "delete 2 cloud groups".
	Action string
	// Fields are the values the request sends, shown in the plan and before
	// the prompt.
	Fields []PlanField
}

// PlanField is one value in a Plan.
type PlanField struct {
	Name  string
	Value string
}

// Begin runs the shared part of a write command before any request that
// changes state:
//
//   - with --dry-run it prints the plan to stdout and returns false;
//   - with --yes it returns true;
//   - when the terminal can't prompt it returns an error that names --yes;
//   - otherwise it shows the plan on stderr and asks for confirmation, and
//     returns ErrAborted unless the user answers yes.
//
// The command proceeds only when Begin returns true and no error.
func (o WriteOptions) Begin(ios *iostreams.IOStreams, p Plan) (bool, error) {
	if o.DryRun {
		return false, writePlan(ios.Out, "Would "+p.Action, p.Fields)
	}
	if o.Yes {
		return true, nil
	}
	if err := o.CheckCanConfirm(ios, p.Action); err != nil {
		return false, err
	}
	if err := writePlan(ios.ErrOut, "This will "+p.Action, p.Fields); err != nil {
		return false, err
	}
	ok, err := Confirm(ios.In, ios.ErrOut, capitalize(p.Action)+"? [y/N]: ")
	if err != nil {
		return false, err
	}
	if !ok {
		return false, ErrAborted
	}
	return true, nil
}

// CheckCanConfirm returns an error when the command will need a prompt that
// can't happen: no --yes, no --dry-run, and stdin or stdout is not a terminal
// (or FALCON_DISABLE_PROMPT is set). A command that looks things up before it
// calls Begin calls this first, so a script fails before any request.
func (o WriteOptions) CheckCanConfirm(ios *iostreams.IOStreams, action string) error {
	if o.Yes || o.DryRun || ios.CanPrompt() {
		return nil
	}
	return fmt.Errorf("refusing to %s without confirmation: the terminal is not interactive, "+
		"the input came from stdin, or FALCON_DISABLE_PROMPT is set; re-run with --yes to proceed", action)
}

// FlagFields returns a PlanField for each of cmd's own flags that has a
// value, in the order the flags were defined, leaving out --yes, --dry-run
// and --output. With setOnly it returns only the flags the user set, also
// one set to "", which shows as ""; use it for an update that sends only
// those. Without it, it includes defaults, for
// a command that sends every field.
func FlagFields(cmd *cobra.Command, setOnly bool) []PlanField {
	var out []PlanField
	flags := cmd.Flags()
	sorted := flags.SortFlags
	flags.SortFlags = false
	defer func() { flags.SortFlags = sorted }()
	inherited := cmd.InheritedFlags()
	flags.VisitAll(func(f *pflag.Flag) {
		if inherited.Lookup(f.Name) != nil || cmd.PersistentFlags().Lookup(f.Name) != nil {
			return
		}
		if slices.Contains([]string{"yes", "dry-run", "output", "help"}, f.Name) || (setOnly && !f.Changed) {
			return
		}
		v := f.Value.String()
		if sv, ok := f.Value.(pflag.SliceValue); ok {
			v = strings.Join(sv.GetSlice(), ", ")
		}
		switch {
		case v != "":
			out = append(out, PlanField{Name: f.Name, Value: v})
		case setOnly:
			// An update sends a flag set to "" as a clear, so the plan shows it.
			out = append(out, PlanField{Name: f.Name, Value: `""`})
		}
	})
	return out
}

// IDsField is the PlanField for the IDs a command acts on.
func IDsField(ids []string) PlanField {
	return PlanField{Name: "ids", Value: strings.Join(ids, ", ")}
}

// Count returns "1 <one>" or "<n> <many>", for Plan.Action.
func Count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func writePlan(w io.Writer, heading string, fields []PlanField) error {
	var b strings.Builder
	b.WriteString(heading)
	if len(fields) > 0 {
		b.WriteString(":")
	}
	b.WriteString("\n")
	for _, f := range fields {
		fmt.Fprintf(&b, "  %s: %s\n", f.Name, f.Value)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
