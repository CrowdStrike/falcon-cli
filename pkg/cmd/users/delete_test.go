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

package users

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
)

func TestConfirm(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input string
		want  bool
	}{
		{input: "y\n", want: true},
		{input: "YES\n", want: true},
		{input: "  yes  \n", want: true},
		{input: "y", want: true},
		{input: "n\n", want: false},
		{input: "\n", want: false},
		{input: "", want: false},
		{input: "yep\n", want: false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%q", tt.input), func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			got, err := confirm(strings.NewReader(tt.input), &out, "Continue? ")
			if err != nil {
				t.Fatalf("confirm: %v", err)
			}
			if got != tt.want {
				t.Errorf("confirm(%q) = %v, want %v", tt.input, got, tt.want)
			}
			if out.String() != "Continue? " {
				t.Errorf("prompt written = %q", out.String())
			}
		})
	}
}

// TestAbortedIsCancel checks that declining the prompt is a cancellation,
// which the CLI turns into its cancel exit code.
func TestAbortedIsCancel(t *testing.T) {
	t.Parallel()
	if !errors.Is(errAborted, cmdutil.ErrCancel) {
		t.Errorf("errAborted = %v, want it to match cmdutil.ErrCancel", errAborted)
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()

	t.Run("deletes every user given by email or UUID", func(t *testing.T) {
		t.Parallel()
		env, rec := newUsersEnv(t)

		out, _, err := env.Run(NewUsersCmd(env.Factory), "delete", "alice@example.com", bobUUID, "--yes")
		if err != nil {
			t.Fatalf("delete error = %v", err)
		}
		if !strings.Contains(out, "Deleted 2 user(s)") {
			t.Errorf("stdout = %q", out)
		}
		var deleted []string
		for _, r := range rec.Requests(usersPath) {
			if r.Method == http.MethodDelete {
				deleted = append(deleted, r.Query.Get("user_uuid"))
			}
		}
		if want := []string{aliceUUID, bobUUID}; !slices.Equal(deleted, want) {
			t.Errorf("deleted = %q, want %q", deleted, want)
		}
	})

	t.Run("deletes nothing when any user is unknown", func(t *testing.T) {
		t.Parallel()
		env, rec := newUsersEnv(t)

		_, _, err := env.Run(NewUsersCmd(env.Factory), "delete", "alice@example.com", nobody, "-y")
		if !errors.Is(err, users.ErrNotFound) {
			t.Fatalf("delete error = %v, want ErrNotFound", err)
		}
		for _, r := range rec.Requests(usersPath) {
			if r.Method == http.MethodDelete {
				t.Errorf("sent DELETE for %s although a user was unknown", r.Query.Get("user_uuid"))
			}
		}
	})
}
