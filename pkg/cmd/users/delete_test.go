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
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
)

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

		out, _, err := env.Run(NewUsersCmd(env.Factory), "delete", "alice@example.com", bobUUID, "--yes", "-o", "csv")
		if err != nil {
			t.Fatalf("delete error = %v", err)
		}
		if want := "EMAIL,RESULT,ERROR,UUID\nalice@example.com,deleted,," + aliceUUID + "\nbob@example.com,deleted,," + bobUUID + "\n"; out != want {
			t.Errorf("stdout = %q, want %q", out, want)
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

	t.Run("goes on after a failure, and exits 1", func(t *testing.T) {
		t.Parallel()
		env, _ := newUsersEnvFailing(t, aliceUUID)

		out, _, err := env.Run(NewUsersCmd(env.Factory), "delete", aliceUUID, bobUUID, "--yes", "-o", "csv")
		if err == nil || err.Error() != "1 of 2 users not deleted (see the ERROR column)" {
			t.Errorf("delete error = %v, want 1 of 2 not deleted", err)
		}
		if !strings.Contains(out, "\nalice@example.com,failed,") || !strings.HasSuffix(out, "\nbob@example.com,deleted,,"+bobUUID+"\n") {
			t.Errorf("stdout = %q, want alice failed and bob deleted", out)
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

	t.Run("dry run looks the users up and deletes nothing", func(t *testing.T) {
		t.Parallel()
		env, rec := newUsersEnv(t)

		out, _, err := env.Run(NewUsersCmd(env.Factory), "delete", "alice@example.com", bobUUID, "--dry-run")
		if err != nil {
			t.Fatalf("delete --dry-run error = %v", err)
		}
		for _, want := range []string{"Would permanently delete 2 user(s):", "alice@example.com", "bob@example.com"} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout missing %q:\n%s", want, out)
			}
		}
		for _, r := range rec.Requests(usersPath) {
			if r.Method == http.MethodDelete {
				t.Errorf("sent DELETE for %s in a dry run", r.Query.Get("user_uuid"))
			}
		}
	})
}
