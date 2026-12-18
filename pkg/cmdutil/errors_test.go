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
	"testing"
)

func TestCancelErrorf(t *testing.T) {
	t.Parallel()

	err := CancelErrorf("aborted: no %s were changed", "hosts")
	if !errors.Is(err, ErrCancel) {
		t.Errorf("errors.Is(%v, ErrCancel) = false, want true", err)
	}
	if !errors.Is(fmt.Errorf("contain: %w", err), ErrCancel) {
		t.Error("a wrapped CancelErrorf error does not match ErrCancel")
	}
	if got, want := err.Error(), "aborted: no hosts were changed"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestFlagErrorf(t *testing.T) {
	t.Parallel()

	err := FlagErrorf("--limit %d is out of range", 0)
	var fe *FlagError
	if !errors.As(err, &fe) {
		t.Fatalf("errors.As(%v, *FlagError) = false, want true", err)
	}
	if got, want := err.Error(), "--limit 0 is out of range"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if errors.Is(err, ErrCancel) {
		t.Error("a FlagError matches ErrCancel")
	}
}
