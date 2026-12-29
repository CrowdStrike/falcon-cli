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
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
)

// Annotations that commands set in cobra.Command.Annotations. Help output,
// the generated command reference and the convention tests read them.
const (
	// AnnotationWrite marks a command that changes tenant state. Tests walk
	// the command tree and check that every command with it has --yes and
	// --dry-run. AddWriteFlags sets it.
	AnnotationWrite = "falcon-cli/write"

	// AnnotationReadOnlyIf names a flag value, as "<flag>=<value>", with
	// which a write command only reads, such as "level=read-only" on rtr
	// run. Read-only mode lets the command run when the flag has that value,
	// ignoring case. Set it with ReadOnlyIf.
	AnnotationReadOnlyIf = "falcon-cli/read-only-if"

	// AnnotationScopes holds the API scopes a command needs, one per line,
	// as the Falcon console names them, such as "Hosts: Read". A scope that
	// only some flags need says which, such as "Hosts: Read (with --filter)".
	// Help output and the command reference print them, and a test checks
	// that every command that calls the API has them. Set it with
	// Annotations.
	AnnotationScopes = "falcon-cli/scopes"

	// AnnotationColumns holds every table column a command can print, comma
	// separated, as the table headers name them. --columns and --sort-by
	// accept only these names, and the shell completes them. A test checks
	// that every command with --columns has it, and that the record's ID is
	// the last column. AddTableFormattingFlags sets it.
	AnnotationColumns = "falcon-cli/columns"

	// AnnotationIDColumn holds the header of the column with the record's
	// ID, output.TableDefinition.ID. A test checks that it is the last
	// column. AddTableFormattingFlags sets it.
	AnnotationIDColumn = "falcon-cli/id-column"
)

// Annotations returns the annotations for a command, or a command group, that
// needs the given API scopes, in the order given. Set them as the
// Annotations of its cobra.Command.
func Annotations(scopes ...falcon.Scope) map[string]string {
	lines := make([]string, len(scopes))
	for i, s := range scopes {
		lines[i] = string(s)
	}
	return map[string]string{AnnotationScopes: strings.Join(lines, "\n")}
}
