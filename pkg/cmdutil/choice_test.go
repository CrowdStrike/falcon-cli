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

import "testing"

func TestChoice(t *testing.T) {
	t.Parallel()
	allowed := []string{"Critical", "High"}
	for _, in := range []string{"HIGH", "High", "high", "hIgH"} {
		if got, err := Choice("severity", in, allowed); err != nil || got != "High" {
			t.Errorf("Choice(%q) = %q, %v; want High", in, got, err)
		}
	}
	if _, err := Choice("severity", "urgent", allowed); err == nil {
		t.Error("Choice(urgent) error = nil, want an error")
	}
	if got, err := Choices("severity", []string{"critical", "HIGH"}, allowed); err != nil || len(got) != 2 || got[0] != "Critical" || got[1] != "High" {
		t.Errorf("Choices = %v, %v", got, err)
	}
}
