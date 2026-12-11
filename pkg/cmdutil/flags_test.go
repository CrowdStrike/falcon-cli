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
	"testing"

	"github.com/spf13/cobra"
)

func TestToOutputTableOptionsMaxColWidth(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		args           []string
		wantWidth      int
		wantNoTruncate bool
	}{
		{name: "default", args: nil, wantWidth: 50},
		{name: "explicit width", args: []string{"--max-col-width", "20"}, wantWidth: 20},
		{name: "zero is unlimited", args: []string{"--max-col-width", "0"}, wantWidth: 0},
		{name: "no-truncate wins", args: []string{"--no-truncate", "--max-col-width", "20"}, wantWidth: 0, wantNoTruncate: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var opts TableFormattingOptions
			cmd := &cobra.Command{Use: "x"}
			AddTableFormattingFlags(cmd, &opts)
			if err := cmd.ParseFlags(tt.args); err != nil {
				t.Fatalf("ParseFlags: %v", err)
			}
			got := opts.ToOutputTableOptions()
			if got.MaxColWidth != tt.wantWidth || got.NoTruncate != tt.wantNoTruncate {
				t.Errorf("got MaxColWidth=%d NoTruncate=%v, want %d/%v",
					got.MaxColWidth, got.NoTruncate, tt.wantWidth, tt.wantNoTruncate)
			}
		})
	}
}
