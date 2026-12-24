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
	"testing"

	"github.com/spf13/cobra"
)

func TestCheckReadOnly(t *testing.T) {
	t.Parallel()
	newCmd := func(write bool, readOnlyIf bool) *cobra.Command {
		root := &cobra.Command{Use: "falcon"}
		cmd := &cobra.Command{Use: "run", RunE: func(*cobra.Command, []string) error { return nil }}
		root.AddCommand(cmd)
		cmd.Flags().String("level", "read-only", "")
		if write {
			AddWriteFlags(cmd, &WriteOptions{})
		}
		if readOnlyIf {
			ReadOnlyIf(cmd, "level", "read-only")
		}
		return cmd
	}

	const refused = "falcon run changes tenant state, and read-only mode is on " +
		"(--read-only, FALCON_READ_ONLY or read_only in the config); use --dry-run to preview the change"

	tests := []struct {
		name       string
		write      bool
		readOnlyIf bool
		args       []string
		wantErr    string // the whole error; "" means allowed
	}{
		{name: "read command", args: []string{}},
		{name: "write command", write: true, args: []string{}, wantErr: refused},
		{name: "write command with --dry-run", write: true, args: []string{"--dry-run"}},
		{name: "write command with --yes", write: true, args: []string{"--yes"}, wantErr: refused},
		{name: "read-only value by default", write: true, readOnlyIf: true, args: []string{}},
		{name: "read-only value in another case", write: true, readOnlyIf: true, args: []string{"--level", " Read-Only "}},
		{name: "other value", write: true, readOnlyIf: true, args: []string{"--level", "admin"}, wantErr: refused + ", or --level read-only"},
		{name: "other value with --dry-run", write: true, readOnlyIf: true, args: []string{"--level", "admin", "--dry-run"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := newCmd(tt.write, tt.readOnlyIf)
			if err := cmd.ParseFlags(tt.args); err != nil {
				t.Fatal(err)
			}
			err := CheckReadOnly(cmd)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("CheckReadOnly() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrReadOnly) {
				t.Fatalf("CheckReadOnly() = %v, want ErrReadOnly", err)
			}
			if err.Error() != tt.wantErr {
				t.Errorf("CheckReadOnly() = %q, want %q", err, tt.wantErr)
			}
		})
	}
}
