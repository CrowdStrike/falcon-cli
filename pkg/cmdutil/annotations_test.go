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

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/spf13/cobra"
)

func TestAnnotations(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		scopes []falcon.Scope
		want   string
	}{
		{name: "one scope", scopes: []falcon.Scope{falcon.ScopeHostsRead}, want: "Hosts: Read"},
		{
			name:   "one scope per line, in the order given",
			scopes: []falcon.Scope{falcon.ScopeHostsWrite, falcon.ScopeHostsRead.With("--filter")},
			want:   "Hosts: Write\nHosts: Read (with --filter)",
		},
		{
			name:   "without",
			scopes: []falcon.Scope{falcon.ScopeCloudPoliciesRead.Without("--ids")},
			want:   "Cloud Security Policies: Read (without --ids)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Annotations(tt.scopes...)
			if len(got) != 1 || got[AnnotationScopes] != tt.want {
				t.Errorf("Annotations() = %q, want only %s: %q", got, AnnotationScopes, tt.want)
			}
		})
	}
}

// TestAddWriteFlagsKeepsScopes checks that AddWriteFlags adds to the
// annotations a command's literal sets rather than replacing them.
func TestAddWriteFlagsKeepsScopes(t *testing.T) {
	t.Parallel()
	cmd := &cobra.Command{Use: "delete", Annotations: Annotations(falcon.ScopeHostsWrite)}
	AddWriteFlags(cmd, &WriteOptions{})
	if got := cmd.Annotations[AnnotationScopes]; got != "Hosts: Write" {
		t.Errorf("scopes = %q after AddWriteFlags, want %q", got, "Hosts: Write")
	}
	if cmd.Annotations[AnnotationWrite] != "true" {
		t.Errorf("AddWriteFlags didn't set %s", AnnotationWrite)
	}
}
