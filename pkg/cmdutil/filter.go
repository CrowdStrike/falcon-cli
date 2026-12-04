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
	"io"
	"regexp"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
)

// fqlSyntaxRe matches a minimal valid FQL clause: field + operator + value.
// A bare word like "severity" with no operator is invalid FQL.
var fqlSyntaxRe = regexp.MustCompile(`[:<>!~]`)

// ValidateFQLFilter returns an error if the filter string looks like malformed FQL
// (e.g. a bare field name with no operator or value).
func ValidateFQLFilter(filter string) error {
	if filter == "" {
		return nil
	}
	if !fqlSyntaxRe.MatchString(filter) {
		return fmt.Errorf("invalid FQL filter %q — missing operator and value\n"+
			"  FQL requires field + operator + value, e.g.:\n"+
			"    --filter \"severity:'high'\"\n"+
			"    --filter \"severity:'high'+status:'open'\"", filter)
	}
	return nil
}

// WarnIfTruncated writes a warning to w and returns nil when err is
// falcon.ErrMaxOffset, so a command can still print the results it has. Any
// other error is returned unchanged.
func WarnIfTruncated(w io.Writer, err error) error {
	if !errors.Is(err, falcon.ErrMaxOffset) {
		return err
	}
	fmt.Fprintf(w, "warning: results are incomplete: %v; narrow --filter to see the rest\n", err)
	return nil
}
