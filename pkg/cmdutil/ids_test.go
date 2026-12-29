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
	"slices"
	"strings"
	"testing"
)

func TestReadIDs(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		stdin   string
		want    []string
		wantErr string
	}{
		{name: "arguments", args: []string{"a", "b"}, stdin: "ignored", want: []string{"a", "b"}},
		{name: "arguments are trimmed and deduplicated", args: []string{" a", "b", "a "}, want: []string{"a", "b"}},
		{name: "stdin", args: []string{"-"}, stdin: "a\n\n  b  \r\nc\na\n", want: []string{"a", "b", "c"}},
		{name: "stdin without a final newline", args: []string{"-"}, stdin: "a\nb", want: []string{"a", "b"}},
		{name: "empty stdin", args: []string{"-"}, stdin: "\n \n", wantErr: "no alert IDs on stdin"},
		{name: "dash with arguments", args: []string{"a", "-"}, wantErr: `"-" reads alert IDs from stdin and can't be combined with arguments`},
		{name: "blank arguments", args: []string{" ", ""}, wantErr: "no alert IDs given"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadIDs(tt.args, strings.NewReader(tt.stdin), "alert IDs")
			if tt.wantErr != "" {
				var fe *FlagError
				if err == nil || err.Error() != tt.wantErr || !errors.As(err, &fe) {
					t.Fatalf("ReadIDs() error = %v, want FlagError %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(got, tt.want) {
				t.Fatalf("ReadIDs() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestReadIDs_LongLine(t *testing.T) {
	long := strings.Repeat("x", maxIDLine+1)
	if _, err := ReadIDs([]string{"-"}, strings.NewReader(long), "alert IDs"); err == nil || !strings.Contains(err.Error(), "read alert IDs from stdin") {
		t.Fatalf("ReadIDs() error = %v, want a read error", err)
	}
}
