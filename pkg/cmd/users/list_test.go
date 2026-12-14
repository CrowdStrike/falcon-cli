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
	"strings"
	"testing"
)

func TestList(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		want    string
		wantSub []string
		notSub  []string
	}{
		{
			name: "csv with chosen columns",
			args: []string{"--output", "csv", "--columns", "email,status,last_login"},
			want: "EMAIL,STATUS,LAST_LOGIN\nalice@example.com,active,2026-11-30\nbob@example.com,pending,\n",
		},
		{
			name:    "client-side grep",
			args:    []string{"--grep", "pending"},
			wantSub: []string{"bob@example.com"},
			notSub:  []string{"alice@example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, _ := newUsersEnv(t)

			out, _, err := env.Run(NewUsersCmd(env.Factory), append([]string{"list"}, tt.args...)...)
			if err != nil {
				t.Fatalf("list error = %v", err)
			}
			if tt.want != "" && out != tt.want {
				t.Errorf("stdout =\n%s\nwant\n%s", out, tt.want)
			}
			for _, s := range tt.wantSub {
				if !strings.Contains(out, s) {
					t.Errorf("stdout missing %q:\n%s", s, out)
				}
			}
			for _, s := range tt.notSub {
				if strings.Contains(out, s) {
					t.Errorf("stdout contains %q:\n%s", s, out)
				}
			}
		})
	}
}
