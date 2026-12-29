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
)

// ErrIncomplete reports that a command printed some of the results it was
// asked for but not all of them: a walk got to the API's depth window after
// the first page (see Walk.Done), or some of the IDs it was given matched
// nothing. Return
// it after printing the results that were found, so a script sees a
// non-zero exit status while stdout still holds the partial output.
var ErrIncomplete = errors.New("results are incomplete")

// NotFound returns an error wrapping ErrIncomplete that names the requested
// IDs that matched nothing, or nil when missing is empty. requested is the
// number of IDs asked for and noun names what they identify, e.g. "hosts".
func NotFound(missing []string, requested int, noun string) error {
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %d of %d IDs did not match any %s: %s",
		ErrIncomplete, len(missing), requested, noun, strings.Join(missing, ", "))
}

// Missing returns the IDs in requested, in order, that no item in found has,
// compared without case. id returns an item's ID. A get command passes the
// result to NotFound.
func Missing[T any](requested []string, found []T, id func(T) string) []string {
	have := make(map[string]bool, len(found))
	for _, f := range found {
		have[strings.ToLower(id(f))] = true
	}
	var missing []string
	for _, r := range requested {
		if !have[strings.ToLower(r)] {
			missing = append(missing, r)
		}
	}
	return missing
}
