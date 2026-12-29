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

package utils

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// newTree builds falcon -> {version (annotated), auth -> config (annotated),
// hosts -> {list, completion}} and lets Cobra add its default completion
// command.
func newTree(t *testing.T) *cobra.Command {
	t.Helper()
	noop := func(*cobra.Command, []string) error { return nil }

	root := &cobra.Command{Use: "falcon"}
	DisableAuthCheck(root)

	version := &cobra.Command{Use: "version", RunE: noop}
	DisableAuthCheck(version)

	auth := &cobra.Command{Use: "auth"}
	authConfig := &cobra.Command{Use: "config", RunE: noop}
	DisableAuthCheck(authConfig)
	auth.AddCommand(authConfig)

	hosts := &cobra.Command{Use: "hosts"}
	hosts.AddCommand(&cobra.Command{Use: "list", RunE: noop})
	// A user command named "completion" below the root still needs auth.
	hosts.AddCommand(&cobra.Command{Use: "completion", RunE: noop})

	root.AddCommand(version, auth, hosts)
	root.InitDefaultCompletionCmd()
	return root
}

func TestIsAuthCheckEnabled(t *testing.T) {
	t.Parallel()

	tests := []struct {
		args []string
		want bool
	}{
		{args: []string{}, want: false},
		{args: []string{"help"}, want: false},
		{args: []string{"version"}, want: false},
		{args: []string{"auth", "config"}, want: false},
		{args: []string{"completion"}, want: false},
		{args: []string{"completion", "zsh"}, want: false},
		{args: []string{"completion", "bash"}, want: false},
		{args: []string{"hosts", "list"}, want: true},
		{args: []string{"hosts", "completion"}, want: true},
		{args: []string{"auth"}, want: true},
	}

	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			root := newTree(t)
			root.InitDefaultHelpCmd()
			cmd, _, err := root.Find(tt.args)
			if err != nil {
				t.Fatalf("Find(%v): %v", tt.args, err)
			}
			if got := IsAuthCheckEnabled(cmd); got != tt.want {
				t.Errorf("IsAuthCheckEnabled(%q) = %v, want %v", cmd.CommandPath(), got, tt.want)
			}
		})
	}
}
