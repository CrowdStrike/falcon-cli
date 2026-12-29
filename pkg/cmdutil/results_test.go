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
	"context"
	"strings"
	"testing"
)

// TestInBatches_Canceled checks that a canceled context stops the batches,
// and that the IDs not tried fail with the context's error.
func TestInBatches_Canceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	got := InBatches(ctx, []string{"a", "b", "c"}, 1, ResultDeleted, func(context.Context, []string) error {
		calls++
		cancel()
		return nil
	})
	if calls != 1 {
		t.Errorf("calls = %d, want 1", calls)
	}
	want := []ItemResult{{ID: "a", Result: ResultDeleted}, {ID: "b", Result: ResultFailed, Error: "context canceled"}, {ID: "c", Result: ResultFailed, Error: "context canceled"}}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("result %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestPrintCreated(t *testing.T) {
	t.Parallel()
	rec := map[string]string{"id": "x1", "name": "n"}
	for _, tt := range []struct{ format, want string }{
		{"", "x1\n"},
		{"table", "x1\n"},
		{"csv", "x1\n"},
		{"jsonl", `{"id":"x1","name":"n"}` + "\n"},
	} {
		var b strings.Builder
		if err := PrintCreated(&b, tt.format, rec, "x1"); err != nil || b.String() != tt.want {
			t.Errorf("format %q: %q, %v; want %q", tt.format, b.String(), err, tt.want)
		}
	}
}
