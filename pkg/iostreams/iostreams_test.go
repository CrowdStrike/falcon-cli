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

package iostreams

import (
	"bytes"
	"testing"
)

// TestShowHints checks that hints are for a terminal or an agent, and that a
// pipe without an agent gets none.
func TestShowHints(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		tty   bool
		agent bool
		want  bool
	}{
		{name: "pipe"},
		{name: "terminal", tty: true, want: true},
		{name: "agent on a pipe", agent: true, want: true},
		{name: "agent at a terminal", tty: true, agent: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := &IOStreams{Out: &bytes.Buffer{}}
			s.SetStdoutTTY(tt.tty)
			s.SetAgent(tt.agent)
			if got := s.ShowHints(); got != tt.want {
				t.Errorf("ShowHints() = %v, want %v", got, tt.want)
			}
		})
	}
}
