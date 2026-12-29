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
	"strings"
	"testing"
)

func TestNotFound(t *testing.T) {
	t.Parallel()

	if err := NotFound(nil, 3, "host"); err != nil {
		t.Errorf("NotFound(nil) = %v, want nil", err)
	}
	err := NotFound([]string{"a", "b"}, 3, "host")
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("NotFound() = %v, want ErrIncomplete", err)
	}
	if want := "2 of 3 IDs did not match any host: a, b"; !strings.Contains(err.Error(), want) {
		t.Errorf("NotFound() = %q, want it to contain %q", err, want)
	}
}

func TestMissing(t *testing.T) {
	t.Parallel()
	type rec struct{ id string }
	found := []rec{{"A"}, {"c"}}
	got := Missing([]string{"a", "b", "C", "d"}, found, func(r rec) string { return r.id })
	if strings.Join(got, ",") != "b,d" {
		t.Errorf("Missing() = %q, want b,d", got)
	}
	if got := Missing([]string{"a"}, found, func(r rec) string { return r.id }); got != nil {
		t.Errorf("Missing() = %q, want nil", got)
	}
}
