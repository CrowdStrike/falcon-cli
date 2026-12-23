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
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// ErrReadOnly is wrapped by the error CheckReadOnly returns when read-only
// mode refuses a command.
var ErrReadOnly = errors.New("read-only mode is on")

// ReadOnlyIf marks write command cmd as read-only when its flag has value,
// so read-only mode lets that invocation run. See AnnotationReadOnlyIf.
func ReadOnlyIf(cmd *cobra.Command, flag, value string) {
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[AnnotationReadOnlyIf] = flag + "=" + value
}

// CheckReadOnly returns an error that wraps ErrReadOnly when cmd would
// change tenant state: it is a write command (AnnotationWrite), it has no
// --dry-run, and its AnnotationReadOnlyIf flag, if any, doesn't have the
// read-only value. Read-only mode calls it before any request.
func CheckReadOnly(cmd *cobra.Command) error {
	if cmd.Annotations[AnnotationWrite] != "true" {
		return nil
	}
	if dryRun, err := cmd.Flags().GetBool("dry-run"); err == nil && dryRun {
		return nil
	}
	allowed := "use --dry-run to preview the change"
	if flag, value, ok := strings.Cut(cmd.Annotations[AnnotationReadOnlyIf], "="); ok {
		if f := cmd.Flags().Lookup(flag); f != nil && strings.EqualFold(strings.TrimSpace(f.Value.String()), value) {
			return nil
		}
		allowed += fmt.Sprintf(", or --%s %s", flag, value)
	}
	return fmt.Errorf("%s changes tenant state, and %w (--read-only, FALCON_READ_ONLY or read_only in the config); %s",
		cmd.CommandPath(), ErrReadOnly, allowed)
}
