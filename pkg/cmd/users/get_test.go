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
	"io"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
)

func TestGet(t *testing.T) {
	t.Parallel()
	env, _ := newUsersEnv(t)

	out, _, err := env.Run(NewUsersCmd(env.Factory), "get", "bob@example.com")
	if err != nil {
		t.Fatalf("get error = %v", err)
	}
	if !strings.Contains(out, bobUUID) || strings.Contains(out, "alice@example.com") {
		t.Errorf("stdout should show only bob:\n%s", out)
	}

	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader("bob@example.com\n\n"))
	out, _, err = env.Run(NewUsersCmd(env.Factory), "get", "-", "--columns", "uuid", "--no-headers")
	if err != nil || out != bobUUID+"\n" {
		t.Errorf("get - = %q, %v; want bob's UUID", out, err)
	}

	_, _, err = env.Run(NewUsersCmd(env.Factory), "get", nobody)
	if !errors.Is(err, users.ErrNotFound) {
		t.Errorf("get %s error = %v, want ErrNotFound", nobody, err)
	}
}
